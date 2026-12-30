import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError, errorMessage } from '@/api/client';
import { systemApi } from '@/api/system';
import type { ConfirmAction } from '@/types/api';
import { toast } from '@/stores/toast';

export interface UseConfirmedActionOptions<TArgs extends unknown[], TResult> {
  /** 确认令牌 action（docs/API.md §17） */
  action: ConfirmAction;
  /** 操作对象（主机 / 服务 / 网络配置标识） */
  target: string;
  /** 用途，默认 "ui:{action}" */
  purpose?: string;
  /**
   * 可选：根据本次调用的参数解析真实操作对象（例如服务重启的目标服务名）。
   * 提供时 run() 立即锁定 target 快照，后续确认/重试均使用同一 target，
   * 避免调用方 setState 异步生效导致申请到旧 target 的确认令牌。
   */
  resolveTarget?: (args: TArgs) => string;
  /**
   * 真正执行的操作。首次调用 token=null；若后端返回 428 CONFIRMATION_REQUIRED，
   * 用户确认后会带确认令牌再次调用（token 非空，调用方需以 X-Confirm-Token 发送）。
   */
  execute: (args: TArgs, token: string | null) => Promise<TResult>;
  /** 成功提示：字符串或函数；未提供则不弹 toast。simulated:true 的结果以 info 级展示 */
  successMessage?: string | ((result: TResult) => string);
  onSuccess?: (result: TResult) => void;
  onError?: (error: unknown) => void;
}

export interface UseConfirmedActionReturn<TArgs extends unknown[], TResult> {
  run: (...args: TArgs) => Promise<void>;
  confirm: () => Promise<void>;
  cancel: () => void;
  reissue: () => Promise<void>;
  reset: () => void;
  running: boolean;
  confirming: boolean;
  issuing: boolean;
  error: string | null;
  open: boolean;
  token: string | null;
  expiresAt: number | null;
  remainingSeconds: number;
  expired: boolean;
  pendingArgs: TArgs | null;
  lastResult: TResult | null;
  /**
   * 当前待确认操作解析后的 action/target（若 options 提供 resolveTarget）。
   * 解决「目标状态在 render 后异步更新（如 setTarget 后立即 run）时，审批弹窗
   * 申请到旧 target 的令牌 → confirm 重放被 422 mismatch 拒绝 → 弹窗一直不关闭」。
   */
  pendingTarget: string;
  pendingAction: ConfirmAction;
}

function isSimulatedResult(value: unknown): boolean {
  return typeof value === 'object' && value !== null && (value as { simulated?: unknown }).simulated === true;
}

/**
 * useConfirmedAction —— 428 二次确认令牌流程：
 *   1) run(...args) 先不带令牌调用 execute
 *   2) 收到 428 CONFIRMATION_REQUIRED → 打开确认对话框并申请令牌（POST /system/confirmations，purpose="ui:"+action）
 *   3) 倒计时（默认 120s）；用户点击确认 → confirm() 携带令牌重试
 *   4) 后端显式 simulated:true / executed:false → 以 info toast 提示"模拟"，不显示绿色成功
 *   5) 令牌过期或失效 → 显示错误，可 reissue() 重新申请
 */
export function useConfirmedAction<TArgs extends unknown[], TResult>(
  options: UseConfirmedActionOptions<TArgs, TResult>,
): UseConfirmedActionReturn<TArgs, TResult> {
  const optionsRef = useRef(options);
  optionsRef.current = options;

  const [open, setOpen] = useState(false);
  const [token, setToken] = useState<string | null>(null);
  const [expiresAt, setExpiresAt] = useState<number | null>(null);
  const [remainingSeconds, setRemainingSeconds] = useState(0);
  const [pendingArgs, setPendingArgs] = useState<TArgs | null>(null);
  const [pendingTarget, setPendingTarget] = useState<string>(options.target);
  const [running, setRunning] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [issuing, setIssuing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastResult, setLastResult] = useState<TResult | null>(null);

  const openRef = useRef(open);
  openRef.current = open;
  const tokenRef = useRef(token);
  tokenRef.current = token;
  const expiresAtRef = useRef(expiresAt);
  expiresAtRef.current = expiresAt;
  const argsRef = useRef(pendingArgs);
  argsRef.current = pendingArgs;
  const targetRef = useRef(pendingTarget);
  targetRef.current = pendingTarget;

  // 倒计时（基于绝对过期时间，避免后台标签页定时器节流造成偏差）
  useEffect(() => {
    if (token === null || expiresAt === null) {
      setRemainingSeconds(0);
      return;
    }
    const tick = () => {
      const remain = Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000));
      setRemainingSeconds(remain);
    };
    tick();
    const timer = setInterval(tick, 500);
    return () => clearInterval(timer);
  }, [token, expiresAt]);

  const expired = token !== null && expiresAt !== null && remainingSeconds <= 0;

  const reset = useCallback(() => {
    setOpen(false);
    setToken(null);
    setExpiresAt(null);
    setRemainingSeconds(0);
    setPendingArgs(null);
    setPendingTarget(optionsRef.current.target);
    targetRef.current = optionsRef.current.target;
    setError(null);
    setIssuing(false);
    setConfirming(false);
  }, []);

  const finishSuccess = useCallback((result: TResult) => {
    const opts = optionsRef.current;
    const simulated = isSimulatedResult(result);
    const message = typeof opts.successMessage === 'function' ? opts.successMessage(result) : opts.successMessage;
    if (message) {
      if (simulated) toast.info(message);
      else toast.success(message);
    }
    setLastResult(result);
    reset();
    opts.onSuccess?.(result);
  }, [reset]);

  const fail = useCallback((err: unknown, fallback: string): string => {
    const opts = optionsRef.current;
    const message = errorMessage(err, fallback);
    opts.onError?.(err);
    return message;
  }, []);

  const requestToken = useCallback(async () => {
    const opts = optionsRef.current;
    setIssuing(true);
    setError(null);
    try {
      const res = await systemApi.issueConfirmation({
        action: opts.action,
        target: targetRef.current || opts.target,
        purpose: opts.purpose ?? `ui:${opts.action}`,
      });
      const parsed = Date.parse(res.expires_at);
      const exp = Number.isFinite(parsed) ? parsed : Date.now() + res.expires_in_seconds * 1000;
      setToken(res.token);
      setExpiresAt(exp);
      setRemainingSeconds(Math.max(0, Math.ceil((exp - Date.now()) / 1000)));
    } catch (err) {
      setToken(null);
      setExpiresAt(null);
      setError(fail(err, '获取确认令牌失败，请稍后重试'));
    } finally {
      setIssuing(false);
    }
  }, [fail]);

  const run = useCallback(
    async (...args: TArgs) => {
      if (running || confirming) return;
      const opts = optionsRef.current;
      // Lock the resolved target for this invocation before any await: callers
      // often set component state (e.g. selected service name) right before
      // run(), and React state is still stale until the next render.
      const resolvedTarget = (() => {
        try {
          if (opts.resolveTarget) return opts.resolveTarget(args);
        } catch {
          /* fall back to option target */
        }
        return opts.target;
      })();
      targetRef.current = resolvedTarget;
      setPendingTarget(resolvedTarget);
      setRunning(true);
      setError(null);
      try {
        const result = await opts.execute(args, null);
        finishSuccess(result);
      } catch (err) {
        if (err instanceof ApiError && err.isConfirmationRequired) {
          setPendingArgs(args);
          setOpen(true);
          setToken(null);
          setExpiresAt(null);
          await requestToken();
        } else {
          const message = fail(err, '操作失败，请稍后重试');
          setError(message);
          toast.error(message);
        }
      } finally {
        setRunning(false);
      }
    },
    [running, confirming, finishSuccess, fail, requestToken],
  );

  const confirm = useCallback(async () => {
    const args = argsRef.current;
    const currentToken = tokenRef.current;
    if (args === null) return;
    if (!currentToken) {
      setError('确认令牌尚未就绪，请重新获取');
      return;
    }
    if (expiresAtRef.current !== null && Date.now() >= expiresAtRef.current) {
      setError('确认令牌已过期，请重新获取后重试');
      return;
    }
    const opts = optionsRef.current;
    setConfirming(true);
    setError(null);
    try {
      const result = await opts.execute(args, currentToken);
      finishSuccess(result);
    } catch (err) {
      if (err instanceof ApiError && err.isConfirmationRequired) {
        setError('确认令牌已失效，请重新获取后重试');
      } else {
        const message = fail(err, '操作失败，请稍后重试');
        setError(message);
        toast.error(message);
      }
    } finally {
      setConfirming(false);
    }
  }, [finishSuccess, fail]);

  const reissue = useCallback(async () => {
    if (issuing || argsRef.current === null) return;
    await requestToken();
  }, [issuing, requestToken]);

  const cancel = useCallback(() => {
    if (confirming) return;
    reset();
  }, [confirming, reset]);

  return {
    run,
    confirm,
    cancel,
    reissue,
    reset,
    running,
    confirming,
    issuing,
    error,
    open,
    token,
    expiresAt,
    remainingSeconds,
    expired,
    pendingArgs,
    lastResult,
    pendingTarget,
    pendingAction: options.action,
  };
}
