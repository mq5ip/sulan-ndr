import { forwardRef, useId, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from 'react';
import * as CheckboxPrimitive from '@radix-ui/react-checkbox';
import * as SwitchPrimitive from '@radix-ui/react-switch';
import { Check, ChevronDown, Minus } from 'lucide-react';
import { cn } from '@/lib/cn';

const controlBase =
  'w-full rounded-md border border-line-2 bg-bg-3 text-body text-ink-1 placeholder:text-ink-4 transition-colors duration-150 hover:border-line-2 focus:border-[color-mix(in_srgb,var(--tj-cyan-500)_70%,transparent)] focus:outline-none focus:shadow-focus disabled:cursor-not-allowed disabled:border-line-2 disabled:bg-bg-3 disabled:text-ink-3 disabled:placeholder:text-ink-3 disabled:hover:border-line-2 disabled:focus:border-line-2 disabled:focus:shadow-none';
const invalidCls = 'border-[color-mix(in_srgb,var(--tj-danger)_70%,transparent)] focus:border-[color-mix(in_srgb,var(--tj-danger)_80%,transparent)] focus:shadow-[0_0_0_2px_color-mix(in_srgb,var(--tj-danger)_35%,transparent)]';

/* ---------------- Field：label + 必填★ + 错误/提示 ---------------- */
export interface FieldProps {
  label?: ReactNode;
  htmlFor?: string;
  required?: boolean;
  error?: string | null;
  hint?: ReactNode;
  className?: string;
  children: ReactNode;
  extra?: ReactNode;
}

export function Field({ label, htmlFor, required, error, hint, className, children, extra }: FieldProps) {
  return (
    <div className={cn('flex flex-col gap-1.5', className)}>
      {label ? (
        <div className="flex items-center justify-between gap-2">
          <label htmlFor={htmlFor} className="text-small font-medium text-ink-2">
            {label}
            {required ? <span className="ml-0.5 text-cinnabar-400" aria-hidden>★</span> : null}
          </label>
          {extra}
        </div>
      ) : null}
      {children}
      {error ? (
        <p role="alert" className="text-small text-cinnabar-400">
          {error}
        </p>
      ) : hint ? (
        <p className="text-small text-ink-3">{hint}</p>
      ) : null}
    </div>
  );
}

/* ---------------- Input ---------------- */
export interface InputProps extends Omit<InputHTMLAttributes<HTMLInputElement>, 'size'> {
  invalid?: boolean;
  inputSize?: 'sm' | 'md';
}

export const Input = forwardRef<HTMLInputElement, InputProps>(function Input(
  { invalid = false, inputSize = 'md', className, ...rest },
  ref,
) {
  return (
    <input
      ref={ref}
      aria-invalid={invalid || undefined}
      className={cn(controlBase, 'px-2.5', inputSize === 'sm' ? 'h-7 text-small' : 'h-8', invalid && invalidCls, className)}
      {...rest}
    />
  );
});

/* ---------------- Textarea ---------------- */
export interface TextareaProps extends TextareaHTMLAttributes<HTMLTextAreaElement> {
  invalid?: boolean;
}

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaProps>(function Textarea(
  { invalid = false, className, rows = 4, ...rest },
  ref,
) {
  return (
    <textarea
      ref={ref}
      rows={rows}
      aria-invalid={invalid || undefined}
      className={cn(controlBase, 'min-h-[80px] resize-y px-2.5 py-2 leading-5', invalid && invalidCls, className)}
      {...rest}
    />
  );
});

/* ---------------- Select（原生 select，暗色定制） ---------------- */
export interface SelectProps extends SelectHTMLAttributes<HTMLSelectElement> {
  invalid?: boolean;
  selectSize?: 'sm' | 'md';
  wrapperClassName?: string;
}

export const Select = forwardRef<HTMLSelectElement, SelectProps>(function Select(
  { invalid = false, selectSize = 'md', className, wrapperClassName, children, ...rest },
  ref,
) {
  const widthPattern = /(?:^|\s)(?:w-|min-w-|max-w-|flex-1|grow|basis-|flex-none)/;
  const hasExplicitWidth = widthPattern.test(className ?? '') || widthPattern.test(wrapperClassName ?? '');
  return (
    <div className={cn('relative inline-flex items-center', !hasExplicitWidth && 'w-full', wrapperClassName)}>
      <select
        ref={ref}
        aria-invalid={invalid || undefined}
        className={cn(
          controlBase,
          'w-full cursor-pointer appearance-none pl-2.5 pr-7',
          selectSize === 'sm' ? 'h-7 text-small' : 'h-8',
          invalid && invalidCls,
          className,
        )}
        {...rest}
      >
        {children}
      </select>
      <ChevronDown size={14} className="pointer-events-none absolute right-2 text-ink-3" aria-hidden />
    </div>
  );
});

/* ---------------- Checkbox ---------------- */
export interface CheckboxProps {
  id?: string;
  checked?: boolean | 'indeterminate';
  onCheckedChange?: (checked: boolean | 'indeterminate') => void;
  disabled?: boolean;
  label?: ReactNode;
  className?: string;
  'aria-label'?: string;
}

export function Checkbox({ id, checked, onCheckedChange, disabled, label, className, ...rest }: CheckboxProps) {
  const autoId = useId();
  const inputId = id ?? autoId;
  const box = (
    <CheckboxPrimitive.Root
      id={inputId}
      checked={checked}
      onCheckedChange={onCheckedChange}
      disabled={disabled}
      aria-label={rest['aria-label'] ?? (typeof label === 'string' ? undefined : undefined)}
      className={cn(
        'inline-flex h-4 w-4 shrink-0 items-center justify-center rounded-sm border border-line-2 bg-bg-3 text-on-accent transition-colors focus-visible:outline-none data-[state=checked]:border-cyan-500 data-[state=checked]:bg-cyan-500 data-[state=indeterminate]:border-cyan-500 data-[state=indeterminate]:bg-cyan-500 disabled:cursor-not-allowed disabled:border-line-2',
        className,
      )}
    >
      <CheckboxPrimitive.Indicator className="inline-flex items-center justify-center">
        {checked === 'indeterminate' ? <Minus size={12} strokeWidth={3} /> : <Check size={12} strokeWidth={3} />}
      </CheckboxPrimitive.Indicator>
    </CheckboxPrimitive.Root>
  );
  if (label === undefined) return box;
  return (
    <label htmlFor={inputId} className={cn('inline-flex cursor-pointer select-none items-center gap-2 text-body text-ink-2', disabled && 'cursor-not-allowed text-ink-3')}>
      {box}
      <span>{label}</span>
    </label>
  );
}

/* ---------------- Switch ---------------- */
export interface SwitchProps {
  id?: string;
  checked?: boolean;
  onCheckedChange?: (checked: boolean) => void;
  disabled?: boolean;
  label?: ReactNode;
  className?: string;
  'aria-label'?: string;
  'aria-describedby'?: string;
  'data-testid'?: string;
}

export function Switch({ id, checked, onCheckedChange, disabled, label, className, ...rest }: SwitchProps) {
  const autoId = useId();
  const inputId = id ?? autoId;
  const sw = (
    <SwitchPrimitive.Root
      id={inputId}
      checked={checked}
      onCheckedChange={onCheckedChange}
      disabled={disabled}
      aria-label={rest['aria-label']}
      aria-describedby={rest['aria-describedby']}
      data-testid={rest['data-testid']}
      className={cn(
        'relative inline-flex h-[18px] w-8 shrink-0 cursor-pointer items-center rounded-full border border-line-2 bg-bg-4 transition-colors focus-visible:outline-none data-[state=checked]:border-[color-mix(in_srgb,var(--tj-cyan-500)_70%,transparent)] data-[state=checked]:bg-cyan-700 disabled:cursor-not-allowed disabled:border-line-2',
      )}
    >
      <SwitchPrimitive.Thumb className="block h-3.5 w-3.5 translate-x-[2px] rounded-full bg-ink-2 transition-transform duration-150 data-[state=checked]:translate-x-[16px] data-[state=checked]:bg-cyan-400" />
    </SwitchPrimitive.Root>
  );
  if (label === undefined) return sw;
  return (
    <label htmlFor={inputId} className={cn('inline-flex cursor-pointer select-none items-center gap-2 text-body text-ink-2', disabled && 'cursor-not-allowed text-ink-3')}>
      {sw}
      <span>{label}</span>
    </label>
  );
}

/* ---------------- Radio / Slider（原生控件轻封装） ---------------- */
export interface RadioProps {
  name: string;
  value: string;
  checked?: boolean;
  onChange?: (value: string) => void;
  disabled?: boolean;
  label: ReactNode;
  className?: string;
}

export function Radio({ name, value, checked, onChange, disabled, label, className }: RadioProps) {
  return (
    <label className={cn('inline-flex cursor-pointer select-none items-center gap-2 text-body text-ink-2', disabled && 'cursor-not-allowed text-ink-3', className)}>
      <input
        type="radio"
        name={name}
        value={value}
        checked={checked}
        disabled={disabled}
        onChange={() => onChange?.(value)}
        className="h-3.5 w-3.5 accent-[var(--tj-cyan-500)]"
      />
      <span>{label}</span>
    </label>
  );
}

export interface SliderProps {
  value: number;
  min?: number;
  max?: number;
  step?: number;
  onChange: (value: number) => void;
  disabled?: boolean;
  label?: ReactNode;
  className?: string;
  'aria-label'?: string;
  'data-testid'?: string;
}

export function Slider({ value, min = 0, max = 100, step = 1, onChange, disabled, label, className, ...rest }: SliderProps) {
  return (
    <label className={cn('flex flex-col gap-1.5', className)}>
      {label ? (
        <span className={cn('flex items-center justify-between text-small', disabled ? 'text-ink-3' : 'text-ink-2')}>
          <span>{label}</span>
          <span className={cn('tj-nums font-mono', disabled ? 'text-ink-3' : 'text-ink-1')}>{value}</span>
        </span>
      ) : null}
      <input
        type="range"
        min={min}
        max={max}
        step={step}
        value={value}
        disabled={disabled}
        aria-label={rest['aria-label']}
        data-testid={rest['data-testid']}
        onChange={(e) => onChange(Number(e.target.value))}
        className="h-1.5 w-full cursor-pointer accent-[var(--tj-cyan-500)] disabled:cursor-not-allowed"
      />
    </label>
  );
}
