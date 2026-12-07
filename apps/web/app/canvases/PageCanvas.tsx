'use client';
import { useEffect, useRef, useState } from 'react';
import { detectQuality } from '../quality';

export type CanvasTheme =
  | 'login-vault'
  | 'signup-genesis'
  | 'dashboard-telemetry'
  | 'devices-usb'
  | 'radar-sweep'
  | 'reports-ledger'
  | 'attacks-matrix'
  | 'account-shield'
  | 'copilot-neural'
  | 'emulator-twin'
  | 'lab-bench'
  | 'finding-evidence'
  | 'xr-spatial'
  | 'audit-network'
  | 'intake-binary'
  | 'telemetry-siem';

type ThemeMode = 'orbital' | 'sweep' | 'grid' | 'pulse';

const PALETTES: Record<CanvasTheme, { c1: string; c2: string; c3: string; mode: ThemeMode }> = {
  'login-vault': { c1: '#22d3ee', c2: '#38bdf8', c3: '#0f172a', mode: 'orbital' },
  'signup-genesis': { c1: '#a855f7', c2: '#22d3ee', c3: '#090d1f', mode: 'pulse' },
  'dashboard-telemetry': { c1: '#22d3ee', c2: '#a855f7', c3: '#020617', mode: 'grid' },
  'devices-usb': { c1: '#34d399', c2: '#22d3ee', c3: '#020617', mode: 'pulse' },
  'radar-sweep': { c1: '#f43f5e', c2: '#a855f7', c3: '#020617', mode: 'sweep' },
  'reports-ledger': { c1: '#38bdf8', c2: '#34d399', c3: '#020617', mode: 'grid' },
  'attacks-matrix': { c1: '#fb7185', c2: '#f59e0b', c3: '#09050e', mode: 'sweep' },
  'account-shield': { c1: '#34d399', c2: '#a855f7', c3: '#020617', mode: 'orbital' },
  'copilot-neural': { c1: '#a855f7', c2: '#38bdf8', c3: '#04091a', mode: 'pulse' },
  'emulator-twin': { c1: '#22d3ee', c2: '#34d399', c3: '#020617', mode: 'grid' },
  'lab-bench': { c1: '#f59e0b', c2: '#22d3ee', c3: '#020617', mode: 'orbital' },
  'finding-evidence': { c1: '#f43f5e', c2: '#22d3ee', c3: '#020617', mode: 'sweep' },
  'xr-spatial': { c1: '#22d3ee', c2: '#c084fc', c3: '#020617', mode: 'orbital' },
  'audit-network': { c1: '#34d399', c2: '#38bdf8', c3: '#020617', mode: 'sweep' },
  'intake-binary': { c1: '#38bdf8', c2: '#22d3ee', c3: '#020617', mode: 'grid' },
  'telemetry-siem': { c1: '#f43f5e', c2: '#22d3ee', c3: '#040816', mode: 'pulse' },
};

const MODE_INDEX: Record<ThemeMode, number> = {
  orbital: 0,
  sweep: 1,
  grid: 2,
  pulse: 3,
};

function hexToLinearRgb(hex: string): [number, number, number] {
  const clean = hex.replace('#', '');
  const n = parseInt(clean.length === 3 ? clean.replace(/(.)/g, '$1$1') : clean, 16);
  const r = Math.pow(((n >> 16) & 255) / 255, 2.2);
  const g = Math.pow(((n >> 8) & 255) / 255, 2.2);
  const b = Math.pow((n & 255) / 255, 2.2);
  return [r, g, b];
}

function mulberry(seed: number) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const RT_VERT = /* glsl */ `
attribute vec2 aPos;
varying vec2 vUv;
void main() {
  vUv = aPos * 0.5 + 0.5;
  gl_Position = vec4(aPos, 0.0, 1.0);
}
`;

// Real-time GLSL Ray-Tracing + Procedural Linear-HDR Circuit Texture + Fluid FBM
// Sky & Caustic Dispersion Shader. Single-pass 3-vertex pipeline across all pages.
const RT_FRAG = /* glsl */ `
precision highp float;
varying vec2 vUv;

uniform float uTime;
uniform vec2 uRes;
uniform vec2 uPointer;
uniform vec3 uC1;
uniform vec3 uC2;
uniform vec3 uC3;
uniform int uMode;
uniform int uSteps;
uniform sampler2D uHdrTex;

float hash12(vec2 p) {
  vec3 p3 = fract(vec3(p.xyx) * 0.1031);
  p3 += dot(p3, p3.yzx + 33.33);
  return fract((p3.x + p3.y) * p3.z);
}

float noise(vec2 p) {
  vec2 i = floor(p);
  vec2 f = fract(p);
  vec2 u = f * f * (3.0 - 2.0 * f);
  return mix(
    mix(hash12(i), hash12(i + vec2(1.0, 0.0)), u.x),
    mix(hash12(i + vec2(0.0, 1.0)), hash12(i + vec2(1.0, 1.0)), u.x),
    u.y
  );
}

float fbm(vec2 p) {
  float v = 0.0;
  float a = 0.52;
  mat2 m = mat2(0.80, -0.60, 0.60, 0.80);
  for (int i = 0; i < 4; i++) {
    v += a * noise(p);
    p = m * p * 2.04 + vec2(1.7, 9.2);
    a *= 0.48;
  }
  return v;
}

mat2 rot(float a) {
  float s = sin(a);
  float c = cos(a);
  return mat2(c, -s, s, c);
}

float sdTorus(vec3 p, vec2 t) {
  vec2 q = vec2(length(p.xz) - t.x, p.y);
  return length(q) - t.y;
}

float sdOctahedron(vec3 p, float s) {
  p = abs(p);
  return (p.x + p.y + p.z - s) * 0.57735027;
}

float sdBox(vec3 p, vec3 b) {
  vec3 q = abs(p) - b;
  return length(max(q, 0.0)) + min(max(q.x, max(q.y, q.z)), 0.0);
}

float smin(float a, float b, float k) {
  float h = clamp(0.5 + 0.5 * (b - a) / k, 0.0, 1.0);
  return mix(b, a, h) - k * h * (1.0 - h);
}

// Scene SDF returns (distance, materialId: 1.0 = dielectric core, 2.0 = silicon plane)
vec2 mapScene(vec3 p) {
  vec3 q = p - vec3(0.0, 0.08, 0.0);
  float dCore = 1e5;

  if (uMode == 0) {
    // Orbital Vault: rotated octahedron crystal + gyroscope ring
    vec3 qc = q;
    qc.xz *= rot(uTime * 0.24);
    qc.xy *= rot(uTime * 0.16);
    float oct = sdOctahedron(qc, 1.08);
    vec3 qr = q;
    qr.yz *= rot(0.95 + sin(uTime * 0.22) * 0.18);
    qr.xz *= rot(-uTime * 0.3);
    float ring = sdTorus(qr, vec2(1.42, 0.045));
    dCore = smin(oct, ring, 0.18);
  } else if (uMode == 1) {
    // LiDAR Sweep: dual crystal prism + scanning halo ring
    vec3 qs = q;
    qs.xz *= rot(uTime * 0.35);
    float prism = sdOctahedron(qs * vec3(1.1, 0.72, 1.1), 1.05);
    float disk = sdTorus(q, vec2(1.55, 0.03));
    dCore = min(prism, disk);
  } else if (uMode == 2) {
    // Silicon Grid: bevelled monolith twin cores
    vec3 qg = q;
    qg.xz *= rot(uTime * 0.18);
    float b1 = sdBox(qg, vec3(0.62, 0.92, 0.62)) - 0.06;
    vec3 qg2 = qg;
    qg2.xy *= rot(0.78);
    float b2 = sdTorus(qg2, vec2(1.36, 0.05));
    dCore = smin(b1, b2, 0.14);
  } else {
    // Pulse Fluid: undulating ferrofluid metaball core
    vec3 qp = q;
    qp.xz *= rot(uTime * 0.22);
    float s0 = length(qp) - 0.78;
    float s1 = length(qp - vec3(sin(uTime * 0.8) * 0.56, cos(uTime * 0.6) * 0.34, cos(uTime * 0.7) * 0.45)) - 0.42;
    float s2 = length(qp + vec3(cos(uTime * 0.65) * 0.52, sin(uTime * 0.9) * 0.3, sin(uTime * 0.55) * 0.48)) - 0.38;
    dCore = smin(smin(s0, s1, 0.45), s2, 0.42);
  }

  // Reflective silicon ground plane with subtle HDR wave displacement
  float floorY = p.y + 1.55 - 0.025 * sin(p.x * 2.2 + uTime * 0.4) * cos(p.z * 2.2 - uTime * 0.35);
  return (dCore < floorY) ? vec2(dCore, 1.0) : vec2(floorY, 2.0);
}

vec3 calcNormal(vec3 p) {
  vec2 e = vec2(0.0025, -0.0025);
  return normalize(
    e.xyy * mapScene(p + e.xyy).x +
    e.yyx * mapScene(p + e.yyx).x +
    e.yxy * mapScene(p + e.yxy).x +
    e.xxx * mapScene(p + e.xxx).x
  );
}

// Analytical HDR Studio Dome + Fluid Turbulence Caustic Backdrop
vec3 sampleHdrEnv(vec3 dir, vec2 screenUv) {
  vec2 flowUv = dir.xy * 1.45 + vec2(uTime * 0.028, -uTime * 0.019) + (uPointer - 0.5) * 0.25;
  float f1 = fbm(flowUv * 1.8);
  float f2 = fbm(flowUv * 3.4 - vec2(f1 * 1.2, uTime * 0.04));
  float caustic = pow(clamp(1.0 - abs(f1 - f2) * 3.8, 0.0, 1.0), 3.0);

  vec4 tex = texture2D(uHdrTex, fract(dir.xz * 0.35 + vec2(f1 * 0.08, uTime * 0.01)));
  float horizonGlow = exp(-abs(dir.y + 0.06) * 4.4);
  float rimSpot = pow(max(dot(dir, normalize(vec3(0.62, 0.58, -0.52))), 0.0), 18.0);
  float rimSpot2 = pow(max(dot(dir, normalize(vec3(-0.68, 0.34, -0.64))), 0.0), 14.0);

  vec3 sky = mix(uC3 * 0.85, uC1 * 0.28, smoothstep(0.28, 0.85, f1));
  sky = mix(sky, uC2 * 0.24, smoothstep(0.45, 0.92, f2));
  sky += (uC1 * 0.95 + uC2 * 0.75) * caustic * 0.42;
  sky += mix(uC1, uC2, 0.5) * horizonGlow * (0.28 + tex.r * 0.22);
  // Linear HDR specular highlights (>1.0)
  sky += uC1 * rimSpot * 3.2 + uC2 * rimSpot2 * 2.6;
  // Crisp HDR pinhole stars
  float star = pow(hash12(floor((screenUv + dir.xy * 0.4) * 340.0)), 36.0);
  sky += mix(uC1, vec3(1.0), 0.6) * star * 1.8;
  return sky;
}

float softShadow(vec3 ro, vec3 rd) {
  float res = 1.0;
  float t = 0.06;
  for (int i = 0; i < 12; i++) {
    float h = mapScene(ro + rd * t).x;
    res = min(res, 7.0 * h / t);
    t += clamp(h, 0.04, 0.35);
    if (res < 0.01 || t > 5.0) break;
  }
  return clamp(res, 0.15, 1.0);
}

void main() {
  vec2 uv = (vUv - 0.5) * vec2(uRes.x / max(uRes.y, 1.0), 1.0);

  // Orbiting pinhole camera subtly responsive to pointer
  vec2 pOff = (uPointer - 0.5) * vec2(1.05, 0.55);
  vec3 ro = vec3(pOff.x * 1.8, 0.28 - pOff.y * 0.9, 4.65);
  vec3 target = vec3(0.0, -0.1, 0.0);
  vec3 fw = normalize(target - ro);
  vec3 rt = normalize(cross(vec3(0.0, 1.0, 0.0), fw));
  vec3 up = cross(fw, rt);
  vec3 rd = normalize(fw + uv.x * rt * 0.78 + uv.y * up * 0.78);

  // Primary ray-march + optical glow accumulation
  float t = 0.0;
  float matId = 0.0;
  float glow = 0.0;
  bool hit = false;

  for (int i = 0; i < 64; i++) {
    if (i >= uSteps) break;
    vec3 p = ro + rd * t;
    vec2 res = mapScene(p);
    glow += 0.012 / (0.04 + abs(res.x) * 4.5);
    if (res.x < 0.0028) {
      hit = true;
      matId = res.y;
      break;
    }
    if (t > 16.0) break;
    t += res.x * 0.92;
  }

  vec3 col = sampleHdrEnv(rd, vUv);

  if (hit) {
    vec3 p = ro + rd * t;
    vec3 n = calcNormal(p);
    vec3 refDir = reflect(rd, n);
    vec3 lightDir = normalize(vec3(0.62, 0.78, 0.42));

    // Exact 1-bounce ray-traced reflection march
    float rtT = 0.05;
    bool rtHit = false;
    float rtMat = 0.0;
    for (int j = 0; j < 18; j++) {
      vec2 rRes = mapScene(p + n * 0.012 + refDir * rtT);
      if (rRes.x < 0.006) {
        rtHit = true;
        rtMat = rRes.y;
        break;
      }
      if (rtT > 8.0) break;
      rtT += rRes.x;
    }

    vec3 envRef = sampleHdrEnv(refDir, vUv);
    if (rtHit) {
      envRef = mix(envRef, rtMat < 1.5 ? uC1 * 1.45 : uC2 * 0.55, 0.55);
    }

    float fresnel = 0.04 + 0.96 * pow(1.0 - max(dot(-rd, n), 0.0), 4.2);
    float diff = max(dot(n, lightDir), 0.0);
    float sh = softShadow(p + n * 0.01, lightDir);

    if (matId < 1.5) {
      // Dielectric glass crystal core with chromatic refraction dispersion
      vec3 refrR = sampleHdrEnv(refract(rd, n, 0.88), vUv);
      vec3 refrG = sampleHdrEnv(refract(rd, n, 0.85), vUv);
      vec3 refrB = sampleHdrEnv(refract(rd, n, 0.81), vUv);
      vec3 disp = vec3(refrR.r, refrG.g, refrB.b);
      vec3 coreTint = mix(uC1, uC2, 0.35 + 0.35 * sin(uTime * 0.5));
      col = mix(disp * 0.72 + coreTint * diff * 0.32 * sh, envRef * 1.35, clamp(fresnel * 1.15, 0.0, 1.0));
      col += coreTint * pow(1.0 - max(dot(-rd, n), 0.0), 2.5) * 0.95;
    } else {
      // Reflective silicon circuit floor driven by procedural HDR trace texture
      vec4 pcb = texture2D(uHdrTex, fract(p.xz * 0.24));
      float gridLine = smoothstep(0.95, 0.995, max(cos(p.x * 3.14159), cos(p.z * 3.14159)));
      vec3 sweepCone = vec3(0.0);
      if (uMode == 1) {
        float ang = atan(p.z, p.x) - uTime * 0.75;
        float sweepMask = exp(-mod(ang + 6.283185, 6.283185) * 2.4);
        sweepCone = uC1 * sweepMask * 0.65;
      }
      vec3 floorBase = uC3 * 0.55 + mix(uC1, uC2, 0.5) * pcb.r * 0.16 + uC1 * gridLine * 0.14 + sweepCone;
      float fade = exp(-t * 0.11);
      col = mix(col, mix(floorBase * (0.4 + 0.6 * sh), envRef, fresnel * (0.45 + 0.45 * pcb.b)), fade);
    }
  }

  // Volumetric HDR halo from proximity glow & subtle radial bloom
  vec3 bloomColor = mix(uC1, uC2, 0.45 + 0.25 * sin(uTime * 0.4));
  col += bloomColor * glow * 0.22;

  // Vignette prior to filmic tone map
  float vig = length((vUv - 0.5) * vec2(1.22, 1.0));
  col *= 1.0 - smoothstep(0.45, 1.12, vig) * 0.48;

  // ACES Filmic Tone Mapping (linear HDR -> display gamut)
  col = (col * (2.51 * col + 0.03)) / (col * (2.43 * col + 0.59) + 0.14);
  col = pow(clamp(col, 0.0, 1.0), vec3(1.0 / 2.2));

  // Sub-LSB ordered dither prevents dark-theme gradient banding
  col += (hash12(gl_FragCoord.xy + fract(uTime * 37.0) * 19.0) - 0.5) * (1.5 / 255.0);

  gl_FragColor = vec4(col, 1.0);
}
`;

function buildHdrCircuitTextureData(size = 256): Uint8Array {
  const data = new Uint8Array(size * size * 4);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const i = (y * size + x) * 4;
      const u = x / size;
      const v = y / size;
      const tx = Math.abs(((u * 16) % 1) - 0.5) < 0.055 ? 1 : 0;
      const ty = Math.abs(((v * 16) % 1) - 0.5) < 0.055 ? 1 : 0;
      const pad = ((Math.floor(u * 16) + Math.floor(v * 16)) % 5 === 0 && tx && ty) ? 1 : 0;
      const wave = 0.5 + 0.5 * Math.sin(u * Math.PI * 32 + v * Math.PI * 16);
      data[i] = Math.min(255, Math.round((tx * 0.6 + ty * 0.4 + pad * 0.4) * 185 + wave * 32));
      data[i + 1] = Math.min(255, Math.round(data[i] * 0.86 + 18));
      data[i + 2] = Math.min(255, Math.round(95 + (tx || ty ? 130 : 30)));
      data[i + 3] = 255;
    }
  }
  return data;
}

function compileShader(gl: WebGLRenderingContext, type: number, src: string): WebGLShader | null {
  const sh = gl.createShader(type);
  if (!sh) return null;
  gl.shaderSource(sh, src);
  gl.compileShader(sh);
  if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) {
    gl.deleteShader(sh);
    return null;
  }
  return sh;
}

// Unified GPU Ray-Tracing + HDR Procedural Texture + Fluid Turbulence Engine
// powering every route's backdrop, with automatic crash-proof fallback to 2D Canvas.
export default function PageCanvas({
  theme,
  opacity = 0.58,
  mixBlendMode = 'normal',
  zIndex = 0,
}: {
  theme: CanvasTheme;
  opacity?: number;
  mixBlendMode?: 'normal' | 'screen';
  zIndex?: number;
}) {
  const ref = useRef<HTMLCanvasElement>(null);
  const [renderMode, setRenderMode] = useState<'rt' | '2d'>('rt');

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const q = detectQuality();
    const cfg = PALETTES[theme];

    if (renderMode === 'rt' && (reduced || !q.hdr || q.rayTraceSteps <= 0)) {
      setRenderMode('2d');
      return;
    }

    if (renderMode === 'rt') {
      const gl =
        (canvas.getContext('webgl2', { alpha: false, antialias: false, powerPreference: 'high-performance' }) as WebGLRenderingContext | null) ??
        (canvas.getContext('webgl', { alpha: false, antialias: false, powerPreference: 'high-performance' }) as WebGLRenderingContext | null);

      if (!gl) {
        setRenderMode('2d');
        return;
      }

      const vs = compileShader(gl, gl.VERTEX_SHADER, RT_VERT);
      const fs = compileShader(gl, gl.FRAGMENT_SHADER, RT_FRAG);
      if (!vs || !fs) {
        if (vs) gl.deleteShader(vs);
        if (fs) gl.deleteShader(fs);
        gl.getExtension('WEBGL_lose_context')?.loseContext();
        setRenderMode('2d');
        return;
      }

      const prog = gl.createProgram();
      if (!prog) {
        gl.deleteShader(vs);
        gl.deleteShader(fs);
        gl.getExtension('WEBGL_lose_context')?.loseContext();
        setRenderMode('2d');
        return;
      }
      gl.attachShader(prog, vs);
      gl.attachShader(prog, fs);
      gl.linkProgram(prog);
      if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
        gl.deleteProgram(prog);
        gl.deleteShader(vs);
        gl.deleteShader(fs);
        gl.getExtension('WEBGL_lose_context')?.loseContext();
        setRenderMode('2d');
        return;
      }
      gl.useProgram(prog);

      const buf = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, buf);
      gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
      const locPos = gl.getAttribLocation(prog, 'aPos');
      gl.enableVertexAttribArray(locPos);
      gl.vertexAttribPointer(locPos, 2, gl.FLOAT, false, 0, 0);

      const tex = gl.createTexture();
      gl.activeTexture(gl.TEXTURE0);
      gl.bindTexture(gl.TEXTURE_2D, tex);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.REPEAT);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.REPEAT);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, 256, 256, 0, gl.RGBA, gl.UNSIGNED_BYTE, buildHdrCircuitTextureData(256));

      const uTime = gl.getUniformLocation(prog, 'uTime');
      const uRes = gl.getUniformLocation(prog, 'uRes');
      const uPointer = gl.getUniformLocation(prog, 'uPointer');
      const uC1 = gl.getUniformLocation(prog, 'uC1');
      const uC2 = gl.getUniformLocation(prog, 'uC2');
      const uC3 = gl.getUniformLocation(prog, 'uC3');
      const uMode = gl.getUniformLocation(prog, 'uMode');
      const uSteps = gl.getUniformLocation(prog, 'uSteps');
      const uHdrTex = gl.getUniformLocation(prog, 'uHdrTex');

      const [c1r, c1g, c1b] = hexToLinearRgb(cfg.c1);
      const [c2r, c2g, c2b] = hexToLinearRgb(cfg.c2);
      const [c3r, c3g, c3b] = hexToLinearRgb(cfg.c3);
      gl.uniform3f(uC1, c1r, c1g, c1b);
      gl.uniform3f(uC2, c2r, c2g, c2b);
      gl.uniform3f(uC3, c3r, c3g, c3b);
      gl.uniform1i(uMode, MODE_INDEX[cfg.mode]);
      gl.uniform1i(uSteps, q.rayTraceSteps);
      gl.uniform1i(uHdrTex, 0);

      let px = 0.5;
      let py = 0.5;
      let tx = 0.5;
      let ty = 0.5;
      const onPointer = (e: PointerEvent) => {
        if (!window.innerWidth || !window.innerHeight) return;
        tx = e.clientX / window.innerWidth;
        ty = 1 - e.clientY / window.innerHeight;
      };

      // Sub-native balanced DPR for fragment ray-tracer keeps 4K displays silky 60fps
      const rtScale = q.tier === 'ultra' ? 0.9 : q.tier === 'high' ? 0.8 : 0.72;
      const resize = () => {
        const dpr = Math.min(1.25, (window.devicePixelRatio || 1) * rtScale);
        const w = Math.max(2, Math.round(canvas.clientWidth * dpr));
        const h = Math.max(2, Math.round(canvas.clientHeight * dpr));
        if (canvas.width !== w || canvas.height !== h) {
          canvas.width = w;
          canvas.height = h;
          gl.viewport(0, 0, w, h);
        }
      };
      const ro = new ResizeObserver(resize);
      ro.observe(canvas);
      resize();

      let raf = 0;
      let alive = true;
      let inView = true;
      let lost = false;
      const t0 = performance.now();

      const onLost = (e: Event) => {
        e.preventDefault();
        lost = true;
        cancelAnimationFrame(raf);
        raf = 0;
        setRenderMode('2d');
      };
      canvas.addEventListener('webglcontextlost', onLost, false);

      const tick = (ms: number) => {
        raf = 0;
        if (!alive || lost || !inView || document.visibilityState !== 'visible') return;
        px += (tx - px) * 0.05;
        py += (ty - py) * 0.05;
        gl.uniform1f(uTime, (ms - t0) * 0.001);
        gl.uniform2f(uRes, canvas.width, canvas.height);
        gl.uniform2f(uPointer, px, py);
        gl.drawArrays(gl.TRIANGLES, 0, 3);
        raf = requestAnimationFrame(tick);
      };

      const startLoop = () => {
        if (alive && !lost && inView && document.visibilityState === 'visible' && !raf) {
          raf = requestAnimationFrame(tick);
        }
      };

      const io =
        typeof IntersectionObserver !== 'undefined'
          ? new IntersectionObserver(
              (entries) => {
                inView = entries.some((e) => e.isIntersecting);
                if (inView) startLoop();
                else {
                  cancelAnimationFrame(raf);
                  raf = 0;
                }
              },
              { rootMargin: '100px' },
            )
          : null;
      io?.observe(canvas);
      document.addEventListener('visibilitychange', startLoop);
      window.addEventListener('pointermove', onPointer, { passive: true });
      startLoop();

      return () => {
        alive = false;
        cancelAnimationFrame(raf);
        io?.disconnect();
        ro.disconnect();
        document.removeEventListener('visibilitychange', startLoop);
        window.removeEventListener('pointermove', onPointer);
        canvas.removeEventListener('webglcontextlost', onLost);
        try {
          gl.deleteTexture(tex);
          gl.deleteBuffer(buf);
          gl.deleteProgram(prog);
          gl.deleteShader(vs);
          gl.deleteShader(fs);
          gl.getExtension('WEBGL_lose_context')?.loseContext();
        } catch {
          /* already disposed */
        }
      };
    }

    // Ultra-lightweight 2D fallback renderer (reduced-motion / ECO / WebGL-less)
    const ctx = canvas.getContext('2d', { alpha: true });
    if (!ctx) return;

    const rng = mulberry(theme.split('').reduce((a, ch) => a * 31 + ch.charCodeAt(0), 7));
    const nodes = Array.from({ length: 24 }, () => ({
      x: rng(),
      y: rng(),
      vx: (rng() - 0.5) * 0.00018,
      vy: (rng() - 0.5) * 0.00018,
      r: 1.2 + rng() * 1.8,
      alt: rng() > 0.5,
    }));

    let px = 0.5;
    let py = 0.5;
    let tx = 0.5;
    let ty = 0.5;

    const onPointer = (e: PointerEvent) => {
      if (!window.innerWidth || !window.innerHeight) return;
      tx = e.clientX / window.innerWidth;
      ty = e.clientY / window.innerHeight;
    };

    const resize = () => {
      const dpr = Math.min(1.25, window.devicePixelRatio || 1);
      const w = Math.max(1, canvas.clientWidth);
      const h = Math.max(1, canvas.clientHeight);
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    const ro = new ResizeObserver(resize);
    ro.observe(canvas);
    resize();

    const makeGlowStamp = (cA: string, cB?: string) => {
      const stamp = document.createElement('canvas');
      stamp.width = 256;
      stamp.height = 256;
      const sg = stamp.getContext('2d');
      if (sg) {
        const grad = sg.createRadialGradient(128, 128, 0, 128, 128, 128);
        grad.addColorStop(0, `${cA}38`);
        if (cB) grad.addColorStop(0.5, `${cB}18`);
        grad.addColorStop(1, 'rgba(2,6,23,0)');
        sg.fillStyle = grad;
        sg.fillRect(0, 0, 256, 256);
      }
      return stamp;
    };
    const stamp1 = makeGlowStamp(cfg.c1, cfg.c2);
    const stamp2 = makeGlowStamp(cfg.c2);

    const draw = (ms: number) => {
      const t = ms * 0.001;
      const w = canvas.clientWidth;
      const h = canvas.clientHeight;
      if (!w || !h) return;

      px += (tx - px) * 0.06;
      py += (ty - py) * 0.06;
      ctx.clearRect(0, 0, w, h);

      const r1 = Math.max(w, h) * 0.72;
      ctx.drawImage(stamp1, w * (0.28 + (px - 0.5) * 0.14) - r1, h * (0.28 + (py - 0.5) * 0.14) - r1, r1 * 2, r1 * 2);
      const r2 = Math.max(w, h) * 0.52;
      ctx.drawImage(stamp2, w * (0.76 - (px - 0.5) * 0.1) - r2, h * (0.74 - (py - 0.5) * 0.1) - r2, r2 * 2, r2 * 2);

      for (const n of nodes) {
        if (!reduced) {
          n.x = (n.x + n.vx + 1) % 1;
          n.y = (n.y + n.vy + 1) % 1;
        }
      }
      const maxDistSq = 190 * 190;
      ctx.lineWidth = 0.75;
      ctx.strokeStyle = cfg.c1;
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        const ax = (a.x + (px - 0.5) * 0.02) * w;
        const ay = (a.y + (py - 0.5) * 0.02) * h;
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const bx = (b.x + (px - 0.5) * 0.02) * w;
          const by = (b.y + (py - 0.5) * 0.02) * h;
          const dx = ax - bx;
          const dy = ay - by;
          const dSq = dx * dx + dy * dy;
          if (dSq < maxDistSq) {
            ctx.globalAlpha = (1 - Math.sqrt(dSq) / 190) * 0.14;
            ctx.beginPath();
            ctx.moveTo(ax, ay);
            ctx.lineTo(bx, by);
            ctx.stroke();
          }
        }
        ctx.globalAlpha = 0.55;
        ctx.fillStyle = a.alt ? cfg.c2 : cfg.c1;
        ctx.beginPath();
        ctx.arc(ax, ay, a.r, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.globalAlpha = 1;
    };

    if (reduced) {
      draw(0);
      return () => ro.disconnect();
    }

    let raf = 0;
    let alive = true;
    let lastDraw = 0;
    const tick = (ms: number) => {
      raf = 0;
      if (!alive || document.visibilityState !== 'visible') return;
      if (ms - lastDraw >= 32) {
        lastDraw = ms;
        draw(ms);
      }
      raf = requestAnimationFrame(tick);
    };
    const startLoop = () => {
      if (alive && document.visibilityState === 'visible' && !raf) {
        raf = requestAnimationFrame(tick);
      }
    };
    document.addEventListener('visibilitychange', startLoop);
    window.addEventListener('pointermove', onPointer, { passive: true });
    startLoop();
    return () => {
      alive = false;
      cancelAnimationFrame(raf);
      document.removeEventListener('visibilitychange', startLoop);
      ro.disconnect();
      window.removeEventListener('pointermove', onPointer);
    };
  }, [theme, renderMode]);

  return (
    <canvas
      key={renderMode}
      ref={ref}
      aria-hidden
      data-canvas-theme={theme}
      data-render-mode={renderMode}
      style={{
        position: 'fixed',
        inset: 0,
        width: '100%',
        height: '100%',
        zIndex,
        opacity,
        mixBlendMode,
        pointerEvents: 'none',
      }}
    />
  );
}
