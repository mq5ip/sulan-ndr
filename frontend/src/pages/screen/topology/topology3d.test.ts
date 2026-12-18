import { describe, expect, it } from 'vitest';
import {
  INITIAL_TOPOLOGY_CAMERA,
  TOPOLOGY_CAMERA_FOCAL,
  TOPOLOGY_FALLBACK_DIMS,
  TOPOLOGY_MAX_ZOOM,
  TOPOLOGY_MIN_ZOOM,
  TOPOLOGY_PAN_LIMIT,
  TOPOLOGY_PITCH_MAX,
  TOPOLOGY_PITCH_MIN,
  TOPOLOGY_SCENE_HEIGHT,
  TOPOLOGY_SCENE_WIDTH,
  cameraTransform,
  clampPan,
  clampPitch,
  isCameraDirty,
  normalizeYaw,
  orbitCamera,
  orbitRingPoints,
  panCamera,
  projectTopologyPoint,
  quadraticCurveFor,
  resetCamera,
  sceneLabelPointForLane,
  scenePointForLane,
  zoomCamera,
  zoomCameraByStep,
  type TopologyCamera,
} from './topology3d';

function cameraAt(overrides: Partial<TopologyCamera> = {}): TopologyCamera {
  return { ...INITIAL_TOPOLOGY_CAMERA, ...overrides };
}

describe('topology3d 相机与轨道几何', () => {
  it('初始相机干净、复位返回独立副本，不共享可变状态', () => {
    const reset = resetCamera();
    expect(reset).toEqual(INITIAL_TOPOLOGY_CAMERA);
    expect(isCameraDirty(reset)).toBe(false);
    reset.yaw = 90;
    expect(INITIAL_TOPOLOGY_CAMERA.yaw).toBe(-28);
    expect(resetCamera().yaw).toBe(-28);
    expect(isCameraDirty(cameraAt({ yaw: -27.9 }))).toBe(true);
    expect(isCameraDirty(cameraAt({ pitch: 25 }))).toBe(true);
    expect(isCameraDirty(cameraAt({ zoom: 1.1 }))).toBe(true);
    expect(isCameraDirty(cameraAt({ panX: 2 }))).toBe(true);
    expect(isCameraDirty(cameraAt({ panY: 2 }))).toBe(true);
  });

  it('偏航环绕到 [-180, 180)，俯仰与平移夹紧，非法输入保持有限值', () => {
    expect(normalizeYaw(-180)).toBe(180);
    expect(normalizeYaw(180)).toBe(180);
    expect(normalizeYaw(370)).toBe(10);
    expect(normalizeYaw(-370)).toBe(-10);
    expect(normalizeYaw(Number.NaN)).toBe(-28);
    expect(clampPitch(999)).toBe(TOPOLOGY_PITCH_MAX);
    expect(clampPitch(-999)).toBe(TOPOLOGY_PITCH_MIN);
    expect(clampPitch(Number.POSITIVE_INFINITY)).toBe(24);
    expect(clampPan(9999)).toBe(TOPOLOGY_PAN_LIMIT);
    expect(clampPan(-9999)).toBe(-TOPOLOGY_PAN_LIMIT);
    expect(clampPan(Number.NaN)).toBe(0);

    const orbited = orbitCamera(cameraAt(), 200, 999);
    expect(orbited.yaw).toBe(172);
    expect(orbited.pitch).toBe(TOPOLOGY_PITCH_MAX);
    expect(orbited.zoom).toBe(1);
    expect(orbitCamera(cameraAt(), Number.NaN, Number.NaN)).toEqual(cameraAt());
    const panned = panCamera(cameraAt(), 5000, -5000);
    expect(panned.panX).toBe(TOPOLOGY_PAN_LIMIT);
    expect(panned.panY).toBe(-TOPOLOGY_PAN_LIMIT);
    const panned2 = panCamera(cameraAt({ panX: 400 }), 100, Number.NaN);
    expect(panned2.panX).toBe(TOPOLOGY_PAN_LIMIT);
    expect(panned2.panY).toBe(0);
    expect(orbitCamera(cameraAt({ zoom: 1.7 }), 10, 0).zoom).toBe(1.7);
  });

  it('缩放限制在 0.5x–3.5x，按钮步进 1.25，乘性缩放与滚轮因子兼容', () => {
    expect(TOPOLOGY_MIN_ZOOM).toBe(0.5);
    expect(TOPOLOGY_MAX_ZOOM).toBe(3.5);
    const stepUp = zoomCameraByStep(cameraAt(), 1);
    expect(stepUp.zoom).toBe(1.25);
    expect(zoomCameraByStep(cameraAt(), -1).zoom).toBe(0.8);
    expect(zoomCamera(cameraAt({ zoom: 3.2 }), 2).zoom).toBe(3.5);
    expect(zoomCamera(cameraAt({ zoom: 0.6 }), 0.1).zoom).toBe(0.5);
    expect(zoomCamera(cameraAt({ zoom: 1.2 }), 0)).toEqual(cameraAt({ zoom: 1.2 }));
    expect(zoomCamera(cameraAt({ zoom: 1.2 }), Number.NaN)).toEqual(cameraAt({ zoom: 1.2 }));
    expect(zoomCamera(cameraAt({ zoom: 1.2 }), Number.POSITIVE_INFINITY)).toEqual(cameraAt({ zoom: 1.2 }));
    expect(zoomCamera(cameraAt({ zoom: 1.2 }), -2)).toEqual(cameraAt({ zoom: 1.2 }));
    expect(zoomCameraByStep(cameraAt({ zoom: 3.4 }), 1).zoom).toBe(3.5);
    const atCap = zoomCameraByStep(cameraAt({ zoom: 3.5 }), 1);
    expect(atCap.zoom).toBe(3.5);
  });

  it('画布 transform 只做平移与缩放，格式稳定且消除 -0', () => {
    expect(cameraTransform(cameraAt())).toBe('translate(0px, 0px) scale(1)');
    expect(cameraTransform(cameraAt({ panX: 36, panY: -18.456, zoom: 1.25 }))).toBe(
      'translate(36px, -18.46px) scale(1.25)',
    );
    expect(cameraTransform(cameraAt({ zoom: 1.33333, panX: -0.001 }))).toBe('translate(0px, 0px) scale(1.333)');
    // 旋转/俯仰不改变 CSS transform，而变化的是三维投影坐标。
    expect(cameraTransform(cameraAt({ yaw: 54, pitch: 40 }))).toBe('translate(0px, 0px) scale(1)');
  });
});

describe('topology3d 轨道分层与透视投影', () => {
  it('三个分区占据不同半径/高度，索引在环内均匀分布，超出容量后升到下一层轨道', () => {
    const ext0 = scenePointForLane('external', 0, 8);
    expect(ext0.x).toBeCloseTo(0, 6);
    expect(ext0.y).toBeCloseTo(-330, 6);
    expect(ext0.z).toBe(-90);
    const ext4 = scenePointForLane('external', 4, 8);
    expect(ext4.x).toBeCloseTo(0, 6);
    expect(ext4.y).toBeCloseTo(330, 6);
    // 容量边界：external 容量 10，第 11 个节点进入半径更大的下一环。
    const ext10 = scenePointForLane('external', 10, 12);
    expect(Math.hypot(ext10.x, ext10.y)).toBeCloseTo(400, 6);
    expect(ext10.z).toBe(-64);
    // internal 容量 8 + ringGap 62 / zGap 44。
    const int0 = scenePointForLane('internal', 0, 8);
    expect(int0.z).toBe(24);
    expect(Math.hypot(int0.x, int0.y)).toBeCloseTo(150, 6);
    const int9 = scenePointForLane('internal', 9, 12);
    expect(Math.hypot(int9.x, int9.y)).toBeCloseTo(212, 6);
    expect(int9.z).toBe(68);
    // probe 容量 6 + ringGap 54 / zGap 46。
    const probe0 = scenePointForLane('probe', 0, 4);
    expect(probe0.z).toBe(190);
    expect(Math.hypot(probe0.x, probe0.y)).toBeCloseTo(236, 6);
    const probe7 = scenePointForLane('probe', 7, 8);
    expect(Math.hypot(probe7.x, probe7.y)).toBeCloseTo(290, 6);
    expect(probe7.z).toBe(236);
    // 三个分区不在同一平面：外环低、核心中、探针高。
    expect(ext0.z).toBeLessThan(int0.z);
    expect(int0.z).toBeLessThan(probe0.z);
  });

  it('索引/总数非法时仍返回有限坐标，不产生 NaN 或越界索引', () => {
    const a = scenePointForLane('external', -5, 8);
    expect(a).toEqual(scenePointForLane('external', 0, 8));
    const b = scenePointForLane('external', 999, 8);
    expect(b).toEqual(scenePointForLane('external', 7, 8));
    const c = scenePointForLane('probe', Number.NaN, 0);
    expect(Number.isFinite(c.x) && Number.isFinite(c.y) && Number.isFinite(c.z)).toBe(true);
    const d = scenePointForLane('internal', 3, Number.NaN);
    expect(d).toEqual(scenePointForLane('internal', 0, 1));
  });

  it('透视投影：场景中心落在画布中心，y 轴向上，越远越小，旋转/俯仰改变投影但不改深度符号', () => {
    const initial = cameraAt();
    const center = projectTopologyPoint({ x: 0, y: 0, z: 0 }, initial, 960, 560);
    expect(center.x).toBe(480);
    expect(center.y).toBe(280);
    expect(center.depth).toBe(0);
    expect(center.perspective).toBe(1);
    expect(TOPOLOGY_CAMERA_FOCAL).toBe(920);
    // 同一 z 下，z 更大的点屏幕 y 更小（向上）。
    const low = projectTopologyPoint({ x: 0, y: 0, z: -90 }, initial, 960, 560);
    const high = projectTopologyPoint({ x: 0, y: 0, z: 190 }, initial, 960, 560);
    expect(high.y).toBeLessThan(low.y);
    // 正深度近大远小：depth = 正的原始深度 * 透视因子，透视因子 > 1。
    const near = projectTopologyPoint({ x: 0, y: 300, z: 100 }, cameraAt({ yaw: 0, pitch: 24 }), 960, 560);
    const far = projectTopologyPoint({ x: 0, y: -300, z: -100 }, cameraAt({ yaw: 0, pitch: 24 }), 960, 560);
    expect(near.depth).toBeGreaterThan(0);
    expect(far.depth).toBeLessThan(0);
    expect(near.perspective).toBeGreaterThan(1);
    expect(far.perspective).toBeLessThan(1);

    const point = { x: 330, y: 0, z: -90 };
    const a = projectTopologyPoint(point, initial, 960, 560);
    const b = projectTopologyPoint(point, cameraAt({ yaw: 62 }), 960, 560);
    const c = projectTopologyPoint(point, cameraAt({ pitch: 60 }), 960, 560);
    expect(a.x).not.toBeCloseTo(b.x, 1);
    expect(a.y).not.toBeCloseTo(c.y, 1);
    expect([a.x, a.y, b.x, b.y, c.x, c.y].every(Number.isFinite)).toBe(true);
  });

  it('投影按视口自适应缩放并夹紧，极窄尺寸回退默认尺寸；非法相机角度回退初值', () => {
    const point = { x: 330, y: 0, z: -90 };
    const wide = projectTopologyPoint(point, cameraAt({ yaw: 0, pitch: 0 }), 1060, 690);
    const narrow = projectTopologyPoint(point, cameraAt({ yaw: 0, pitch: 0 }), 480, 320);
    expect(wide.x).toBeGreaterThan(narrow.x - 240);
    const atCenter = projectTopologyPoint({ x: 0, y: 0, z: 0 }, cameraAt(), 480, 320);
    expect(atCenter.x).toBe(240);
    expect(atCenter.y).toBe(160);
    expect(projectTopologyPoint(point, cameraAt(), 0, 0)).toEqual(
      projectTopologyPoint(point, cameraAt(), TOPOLOGY_FALLBACK_DIMS.width, TOPOLOGY_FALLBACK_DIMS.height),
    );
    expect(projectTopologyPoint(point, cameraAt(), -10, Number.NaN)).toEqual(
      projectTopologyPoint(point, cameraAt(), TOPOLOGY_FALLBACK_DIMS.width, TOPOLOGY_FALLBACK_DIMS.height),
    );
    expect(projectTopologyPoint(point, { yaw: Number.NaN, pitch: Number.POSITIVE_INFINITY }, 960, 560)).toEqual(
      projectTopologyPoint(point, cameraAt(), 960, 560),
    );
    // 场景宽高比 1060:690 通过 fit 映射到当前视口。
    const fit = Math.min(1.05, Math.max(0.32, Math.min(960 / TOPOLOGY_SCENE_WIDTH, 560 / TOPOLOGY_SCENE_HEIGHT)));
    const edge = projectTopologyPoint({ x: 100, y: 0, z: 0 }, cameraAt({ yaw: 0, pitch: 0 }), 960, 560);
    expect(edge.x - 480).toBeCloseTo(100 * fit, 6);
  });
});

describe('topology3d 轨道环、贝塞尔边与标签锚点', () => {
  it('轨道环折线闭合、点数受控，并随相机旋转产生不同的投影点', () => {
    const points = orbitRingPoints(330, -122, cameraAt(), 960, 560);
    const coords = points.split(' ');
    expect(coords).toHaveLength(65);
    expect(coords[0]).toBe(coords[coords.length - 1]);
    expect(coords.every((p) => /^-?\d+\.\d,-?\d+\.\d+$/.test(p))).toBe(true);
    const rotated = orbitRingPoints(330, -122, cameraAt({ yaw: 40 }), 960, 560);
    expect(rotated).not.toBe(points);
    expect(orbitRingPoints(330, -122, cameraAt(), 960, 560, 2).split(' ')).toHaveLength(9);
    const allFinite = rotated.split(' ').every((pair) => pair.split(',').every((n) => Number.isFinite(Number(n))));
    expect(allFinite).toBe(true);
  });

  it('二次贝塞尔边按 key 稳定弯曲，方向箭头端点与数据点精确一致，零长度边不产生 NaN', () => {
    const s = { x: 100, y: 120 };
    const t = { x: 420, y: 300 };
    const a = quadraticCurveFor(s, t, 'ip:203.0.113.9->asset:db-01');
    const b = quadraticCurveFor(s, t, 'ip:203.0.113.9->asset:db-01');
    expect(b).toEqual(a);
    expect(a.d).toBe(
      `M 100.00 120.00 Q ${a.cx.toFixed(2)} ${a.cy.toFixed(2)} 420.00 300.00`,
    );
    // 曲线中点（t=0.5）是 source / control / target 的加权平均。
    expect(a.midX).toBeCloseTo((s.x + 2 * a.cx + t.x) / 4, 6);
    expect(a.midY).toBeCloseTo((s.y + 2 * a.cy + t.y) / 4, 6);
    // 控制点在 source→target 中垂线方向偏出，弯幅在 16–44 之间。
    const dx = t.x - s.x;
    const dy = t.y - s.y;
    const len = Math.hypot(dx, dy);
    const offset = (a.cx - (s.x + t.x) / 2) * (-dy / len) + (a.cy - (s.y + t.y) / 2) * (dx / len);
    expect(Math.abs(offset)).toBeGreaterThanOrEqual(16);
    expect(Math.abs(offset)).toBeLessThanOrEqual(44);
    expect(a.cx).toBeCloseTo((s.x + t.x) / 2 - (dy / len) * offset, 6);
    expect(a.cy).toBeCloseTo((s.y + t.y) / 2 + (dx / len) * offset, 6);

    const degenerate = quadraticCurveFor(s, s, 'self-loop');
    expect(degenerate.cx).toBe(s.x);
    expect(degenerate.cy).toBe(s.y);
    expect(degenerate.d).toBe('M 100.00 120.00 Q 100.00 120.00 100.00 120.00');
    expect(Number.isFinite(degenerate.midX) && Number.isFinite(degenerate.midY)).toBe(true);
    const far = quadraticCurveFor({ x: 0, y: 0 }, { x: 600, y: 0 }, 'long-edge');
    expect(Math.abs(far.cy - 0)).toBeLessThanOrEqual(44);
  });

  it('三个分区标签锚点在场景中彼此分离，投影为有限屏幕坐标', () => {
    const labels = {
      external: sceneLabelPointForLane('external'),
      internal: sceneLabelPointForLane('internal'),
      probe: sceneLabelPointForLane('probe'),
    };
    expect(new Set([labels.external, labels.internal, labels.probe].map((p) => `${p.x},${p.y},${p.z}`)).size).toBe(3);
    expect(labels.external.z).toBeLessThan(labels.internal.z);
    expect(labels.internal.z).toBeLessThan(labels.probe.z);
    for (const anchor of Object.values(labels)) {
      const p = projectTopologyPoint(anchor, cameraAt(), 960, 560);
      expect(Number.isFinite(p.x) && Number.isFinite(p.y)).toBe(true);
    }
  });
});
