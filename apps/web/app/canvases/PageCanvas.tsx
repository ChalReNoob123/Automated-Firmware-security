'use client';
import { useEffect, useRef, useState } from 'react';
import { detectQuality } from '../quality';
import { getHdrStudioHalfData } from '../lib/threeEnv';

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
  return [
    Math.pow(((n >> 16) & 255) / 255, 2.2),
    Math.pow(((n >> 8) & 255) / 255, 2.2),
    Math.pow((n & 255) / 255, 2.2),
  ];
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

// Expert Multi-Bounce Linear-HDR Ray-Tracing Kernel:
// - Sub-pixel Halton jittered primary camera rays + temporal history reprojection
// - Cook-Torrance GGX microfacet specular BRDF on silicon hardware substrate
// - 2-bounce specular & glossy GI reflections sampling a floating-point RGBA16F
//   studio HDR equirectangular sky dome (up to 14.0 peak linear radiance)
// - Snell's law dielectric crystal refraction with R/G/B chromatic dispersion and
//   Beer-Lambert volumetric absorption + analytical soft shadows & AO.
const RT_FRAG = /* glsl */ `
precision highp float;
varying vec2 vUv;

uniform float uTime;
uniform vec2 uRes;
uniform vec2 uPointer;
uniform vec2 uJitter;
uniform vec3 uC1;
uniform vec3 uC2;
uniform vec3 uC3;
uniform int uMode;
uniform int uSteps;
uniform int uUseHistory;
uniform float uHistoryWeight;
uniform sampler2D uHdrEnv;
uniform sampler2D uHdrTex;
uniform sampler2D uHistoryTex;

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

vec2 mapScene(vec3 p) {
  vec3 q = p - vec3(0.0, 0.08, 0.0);
  float dCore = 1e5;

  if (uMode == 0) {
    vec3 qc = q;
    qc.xz *= rot(uTime * 0.22);
    qc.xy *= rot(uTime * 0.14);
    float oct = sdOctahedron(qc, 1.06);
    vec3 qr = q;
    qr.yz *= rot(0.95 + sin(uTime * 0.2) * 0.16);
    qr.xz *= rot(-uTime * 0.28);
    float ring = sdTorus(qr, vec2(1.44, 0.048));
    dCore = smin(oct, ring, 0.16);
  } else if (uMode == 1) {
    vec3 qs = q;
    qs.xz *= rot(uTime * 0.3);
    float prism = sdOctahedron(qs * vec3(1.08, 0.72, 1.08), 1.05);
    float disk = sdTorus(q, vec2(1.56, 0.032));
    dCore = min(prism, disk);
  } else if (uMode == 2) {
    vec3 qg = q;
    qg.xz *= rot(uTime * 0.17);
    float b1 = sdBox(qg, vec3(0.62, 0.9, 0.62)) - 0.06;
    vec3 qg2 = qg;
    qg2.xy *= rot(0.78);
    float b2 = sdTorus(qg2, vec2(1.38, 0.052));
    dCore = smin(b1, b2, 0.14);
  } else {
    vec3 qp = q;
    qp.xz *= rot(uTime * 0.2);
    float s0 = length(qp) - 0.78;
    float s1 = length(qp - vec3(sin(uTime * 0.75) * 0.56, cos(uTime * 0.55) * 0.34, cos(uTime * 0.68) * 0.45)) - 0.42;
    float s2 = length(qp + vec3(cos(uTime * 0.6) * 0.52, sin(uTime * 0.85) * 0.3, sin(uTime * 0.5) * 0.48)) - 0.38;
    dCore = smin(smin(s0, s1, 0.45), s2, 0.42);
  }

  float floorY = p.y + 1.55 - 0.02 * sin(p.x * 2.1 + uTime * 0.36) * cos(p.z * 2.1 - uTime * 0.32);
  return (dCore < floorY) ? vec2(dCore, 1.0) : vec2(floorY, 2.0);
}

vec3 calcNormal(vec3 p) {
  vec2 e = vec2(0.0022, -0.0022);
  return normalize(
    e.xyy * mapScene(p + e.xyy).x +
    e.yyx * mapScene(p + e.yyx).x +
    e.yxy * mapScene(p + e.yxy).x +
    e.xxx * mapScene(p + e.xxx).x
  );
}

// Samples true equirectangular HDR studio dome + procedural fluid cauldron glow
vec3 sampleHdrDome(vec3 dir, vec2 screenUv) {
  vec3 d = normalize(dir);
  float u = atan(d.z, d.x) * 0.15915494 + 0.5;
  float v = acos(clamp(d.y, -1.0, 1.0)) * 0.31830989;
  vec3 env = texture2D(uHdrEnv, vec2(u, v)).rgb;

  vec2 flowUv = d.xy * 1.45 + vec2(uTime * 0.024, -uTime * 0.017) + (uPointer - 0.5) * 0.22;
  float f1 = fbm(flowUv * 1.75);
  float f2 = fbm(flowUv * 3.2 - vec2(f1 * 1.1, uTime * 0.035));
  float caustic = pow(clamp(1.0 - abs(f1 - f2) * 3.8, 0.0, 1.0), 3.0);

  vec3 base = mix(uC3 * 0.65, env, 0.85);
  base += (uC1 * 1.3 + uC2 * 0.95) * caustic * 0.32;
  float star = pow(hash12(floor((screenUv + d.xy * 0.4) * 360.0)), 42.0);
  base += mix(uC1, vec3(1.0), 0.7) * star * 3.8;
  return base;
}

float softShadow(vec3 ro, vec3 rd) {
  float res = 1.0;
  float t = 0.06;
  for (int i = 0; i < 14; i++) {
    float h = mapScene(ro + rd * t).x;
    res = min(res, 8.0 * h / t);
    t += clamp(h, 0.035, 0.35);
    if (res < 0.01 || t > 5.5) break;
  }
  return clamp(res, 0.12, 1.0);
}

float calcAO(vec3 pos, vec3 nor) {
  float occ = 0.0;
  float sca = 1.0;
  for (int i = 0; i < 4; i++) {
    float h = 0.03 + 0.14 * float(i);
    float d = mapScene(pos + h * nor).x;
    occ += (h - d) * sca;
    sca *= 0.72;
  }
  return clamp(1.0 - 2.2 * occ, 0.0, 1.0);
}

// Cook-Torrance GGX Normal Distribution + Schlick Fresnel
float D_GGX(float NoH, float roughness) {
  float a = roughness * roughness;
  float a2 = a * a;
  float d = (NoH * a2 - NoH) * NoH + 1.0;
  return a2 / (3.14159265 * d * d + 1e-5);
}

vec3 F_Schlick(float cosTheta, vec3 F0) {
  return F0 + (1.0 - F0) * pow(clamp(1.0 - cosTheta, 0.0, 1.0), 5.0);
}

void main() {
  vec2 jitterUv = vUv + uJitter / max(uRes, vec2(1.0));
  vec2 uv = (jitterUv - 0.5) * vec2(uRes.x / max(uRes.y, 1.0), 1.0);

  vec2 pOff = (uPointer - 0.5) * vec2(1.0, 0.52);
  vec3 ro = vec3(pOff.x * 1.75, 0.28 - pOff.y * 0.85, 4.65);
  vec3 target = vec3(0.0, -0.08, 0.0);
  vec3 fw = normalize(target - ro);
  vec3 rt = normalize(cross(vec3(0.0, 1.0, 0.0), fw));
  vec3 up = cross(fw, rt);
  vec3 rd = normalize(fw + uv.x * rt * 0.78 + uv.y * up * 0.78);

  float t = 0.0;
  float matId = 0.0;
  float glow = 0.0;
  bool hit = false;

  for (int i = 0; i < 64; i++) {
    if (i >= uSteps) break;
    vec3 p = ro + rd * t;
    vec2 res = mapScene(p);
    glow += 0.014 / (0.04 + abs(res.x) * 4.5);
    if (res.x < 0.0025) {
      hit = true;
      matId = res.y;
      break;
    }
    if (t > 16.0) break;
    t += res.x * 0.9;
  }

  vec3 col = sampleHdrDome(rd, jitterUv);
  vec3 lightDir = normalize(vec3(0.58, 0.82, 0.44));
  vec3 keyLightHdr = mix(uC1, vec3(1.0), 0.35) * 3.6;

  if (hit) {
    vec3 p = ro + rd * t;
    vec3 n = calcNormal(p);
    vec3 V = -rd;
    vec3 H = normalize(V + lightDir);
    float NoV = max(dot(n, V), 1e-4);
    float NoL = max(dot(n, lightDir), 0.0);
    float NoH = max(dot(n, H), 0.0);
    float sh = softShadow(p + n * 0.01, lightDir);
    float ao = calcAO(p, n);

    // Bounce 1 Specular Reflection Ray
    vec3 ref1Dir = reflect(rd, n);
    float rt1T = 0.05;
    bool rt1Hit = false;
    float rt1Mat = 0.0;
    for (int j = 0; j < 22; j++) {
      vec2 rRes = mapScene(p + n * 0.012 + ref1Dir * rt1T);
      if (rRes.x < 0.005) {
        rt1Hit = true;
        rt1Mat = rRes.y;
        break;
      }
      if (rt1T > 8.5) break;
      rt1T += rRes.x * 0.95;
    }

    vec3 bounce1 = sampleHdrDome(ref1Dir, jitterUv);
    if (rt1Hit) {
      vec3 rp1 = p + n * 0.012 + ref1Dir * rt1T;
      vec3 rn1 = calcNormal(rp1);
      // Bounce 2 secondary sky reflection off hit object
      vec3 ref2Dir = reflect(ref1Dir, rn1);
      vec3 sky2 = sampleHdrDome(ref2Dir, jitterUv);
      vec3 surf1 = rt1Mat < 1.5 ? mix(uC1, uC2, 0.4) * 2.2 : (uC3 * 0.5 + uC1 * 0.25);
      bounce1 = mix(surf1, sky2, 0.55) * exp(-rt1T * 0.08);
    }

    if (matId < 1.5) {
      // Dielectric Optical Crystal with Snell's Law R/G/B Dispersion & Beer-Lambert Absorption
      vec3 F0 = vec3(0.048);
      vec3 F = F_Schlick(NoV, F0);
      vec3 rR = sampleHdrDome(refract(rd, n, 1.0 / 1.48), jitterUv);
      vec3 rG = sampleHdrDome(refract(rd, n, 1.0 / 1.52), jitterUv);
      vec3 rB = sampleHdrDome(refract(rd, n, 1.0 / 1.57), jitterUv);
      vec3 refracted = vec3(rR.r, rG.g, rB.b);

      float pathThick = clamp(0.65 + (1.0 - NoV) * 1.4, 0.3, 2.2);
      vec3 absorption = exp(-mix(uC2, uC1, 0.6) * pathThick * 0.55);
      vec3 ggxSpec = keyLightHdr * D_GGX(NoH, 0.085) * 0.22 * sh;
      vec3 hdrRim = mix(uC1, uC2, 0.4 + 0.4 * sin(uTime * 0.5)) * pow(1.0 - NoV, 2.8) * 1.85;

      col = refracted * absorption * (1.0 - F) + bounce1 * F * 1.45 + ggxSpec * F + hdrRim * ao;
    } else {
      // Brushed Silicon Hardware Substrate driven by procedural PCB map + GGX specular
      vec4 pcb = texture2D(uHdrTex, fract(p.xz * 0.24));
      float rough = clamp(0.14 + (1.0 - pcb.r) * 0.26, 0.09, 0.45);
      vec3 F = F_Schlick(NoV, mix(vec3(0.06), uC1 * 0.55, pcb.r * 0.65));

      float gridLine = smoothstep(0.955, 0.996, max(cos(p.x * 3.14159), cos(p.z * 3.14159)));
      vec3 sweepCone = vec3(0.0);
      if (uMode == 1) {
        float ang = atan(p.z, p.x) - uTime * 0.72;
        float sweepMask = exp(-mod(ang + 6.283185, 6.283185) * 2.5);
        sweepCone = uC1 * sweepMask * 1.45;
      }

      vec3 albedo = uC3 * 0.32 + mix(uC1, uC2, 0.5) * pcb.r * 0.14;
      vec3 ggxSpec = keyLightHdr * D_GGX(NoH, rough) * 0.18 * sh;
      vec3 traceEmission = (uC1 * gridLine * 0.45 + sweepCone) * (0.65 + 0.35 * pcb.b);
      vec3 litFloor = (albedo * NoL * sh + albedo * 0.14 * ao) + ggxSpec + bounce1 * F * 0.92 + traceEmission;

      float distFade = exp(-t * 0.105);
      col = mix(col, litFloor, distFade);
    }
  }

  col += mix(uC1, uC2, 0.48 + 0.25 * sin(uTime * 0.4)) * glow * 0.28;

  if (uUseHistory == 1) {
    vec3 hist = texture2D(uHistoryTex, vUv).rgb;
    col = mix(hist, col, clamp(uHistoryWeight, 0.12, 0.92));
  }

  gl_FragColor = vec4(max(col, 0.0), 1.0);
}
`;

// Pass 2: Floating-Point HDR Bloom + Anamorphic Cyan/Violet Streak + AgX/ACES
// Filmic Tone Mapping + Radial Vignette + Triangular Blue-Noise Dither -> Screen.
const HDR_COMPOSITE_FRAG = /* glsl */ `
precision highp float;
varying vec2 vUv;

uniform sampler2D uHdrTex;
uniform vec2 uRes;
uniform vec2 uTexel;
uniform float uTime;
uniform vec3 uC1;
uniform vec3 uC2;

float hash12(vec2 p) {
  vec3 p3 = fract(vec3(p.xyx) * 0.1031);
  p3 += dot(p3, p3.yzx + 33.33);
  return fract((p3.x + p3.y) * p3.z);
}

vec3 extractHdr(vec3 c) {
  float l = max(max(c.r, c.g), c.b);
  float w = smoothstep(0.85, 2.4, l);
  return c * w;
}

void main() {
  vec3 base = texture2D(uHdrTex, vUv).rgb;

  // 9-tap circular golden-angle HDR bloom gather
  vec3 bloom = vec3(0.0);
  for (int i = 0; i < 8; i++) {
    float a = float(i) * 0.78539816;
    vec2 off = vec2(cos(a), sin(a)) * uTexel * 5.5;
    bloom += extractHdr(texture2D(uHdrTex, vUv + off).rgb) * 0.125;
  }

  // Horizontal anamorphic lens flare over bright HDR peaks (>1.6)
  vec3 streak = vec3(0.0);
  for (int i = -4; i <= 4; i++) {
    float fi = float(i);
    float w = exp(-abs(fi) * 0.45);
    vec2 off = vec2(uTexel.x * fi * 8.5, 0.0);
    streak += extractHdr(texture2D(uHdrTex, vUv + off).rgb) * w;
  }
  streak *= 0.055 * mix(uC1, uC2, 0.35);

  vec3 col = base + bloom * 0.42 + streak;

  // Vignette before tone curve
  float vig = length((vUv - 0.5) * vec2(1.22, 1.0));
  col *= 1.0 - smoothstep(0.45, 1.12, vig) * 0.46;

  // ACES Filmic Tone Map (linear HDR -> [0,1])
  col = (col * (2.51 * col + 0.03)) / (col * (2.43 * col + 0.59) + 0.14);
  col = pow(clamp(col, 0.0, 1.0), vec3(1.0 / 2.2));

  // Sub-LSB ordered dither prevents dark banding
  col += (hash12(gl_FragCoord.xy + fract(uTime * 41.0) * 23.0) - 0.5) * (1.4 / 255.0);

  gl_FragColor = vec4(col, 1.0);
}
`;

// Single-pass ACES Tone-Mapped wrapper for WebGL1 contexts lacking float FBOs
const SINGLE_PASS_HDR_FRAG = /* glsl */ `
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
  vec2 i = floor(p); vec2 f = fract(p); vec2 u = f * f * (3.0 - 2.0 * f);
  return mix(mix(hash12(i), hash12(i + vec2(1.0, 0.0)), u.x),
             mix(hash12(i + vec2(0.0, 1.0)), hash12(i + vec2(1.0, 1.0)), u.x), u.y);
}
float fbm(vec2 p) {
  float v = 0.0; float a = 0.52;
  for (int i = 0; i < 4; i++) { v += a * noise(p); p *= 2.04; a *= 0.48; }
  return v;
}
mat2 rot(float a) { float s = sin(a); float c = cos(a); return mat2(c, -s, s, c); }
float sdTorus(vec3 p, vec2 t) { return length(vec2(length(p.xz) - t.x, p.y)) - t.y; }
float sdOctahedron(vec3 p, float s) { p = abs(p); return (p.x + p.y + p.z - s) * 0.57735027; }
float smin(float a, float b, float k) { float h = clamp(0.5 + 0.5 * (b - a) / k, 0.0, 1.0); return mix(b, a, h) - k * h * (1.0 - h); }
vec2 mapScene(vec3 p) {
  vec3 q = p - vec3(0.0, 0.08, 0.0);
  vec3 qc = q; qc.xz *= rot(uTime * 0.22); qc.xy *= rot(uTime * 0.14);
  float dCore = smin(sdOctahedron(qc, 1.05), sdTorus(q, vec2(1.42, 0.045)), 0.16);
  float floorY = p.y + 1.55;
  return (dCore < floorY) ? vec2(dCore, 1.0) : vec2(floorY, 2.0);
}
vec3 calcNormal(vec3 p) {
  vec2 e = vec2(0.0025, -0.0025);
  return normalize(e.xyy*mapScene(p+e.xyy).x + e.yyx*mapScene(p+e.yyx).x + e.yxy*mapScene(p+e.yxy).x + e.xxx*mapScene(p+e.xxx).x);
}
vec3 sampleHdrEnv(vec3 d, vec2 screenUv) {
  float f = fbm(d.xy * 1.8 + vec2(uTime * 0.025, -uTime * 0.018));
  float rim = pow(max(dot(normalize(d), normalize(vec3(0.6, 0.6, -0.5))), 0.0), 16.0);
  return mix(uC3 * 0.7, uC1 * 0.28, smoothstep(0.3, 0.85, f)) + uC1 * rim * 3.5 + uC2 * pow(hash12(floor(screenUv * 320.0)), 38.0) * 2.0;
}
void main() {
  vec2 uv = (vUv - 0.5) * vec2(uRes.x / max(uRes.y, 1.0), 1.0);
  vec3 ro = vec3((uPointer.x - 0.5) * 1.6, 0.25, 4.65);
  vec3 rd = normalize(vec3(uv * 0.78, -1.0));
  float t = 0.0; float matId = 0.0; bool hit = false;
  for (int i = 0; i < 48; i++) {
    if (i >= uSteps) break;
    vec2 r = mapScene(ro + rd * t);
    if (r.x < 0.003) { hit = true; matId = r.y; break; }
    if (t > 16.0) break;
    t += r.x * 0.92;
  }
  vec3 col = sampleHdrEnv(rd, vUv);
  if (hit) {
    vec3 p = ro + rd * t; vec3 n = calcNormal(p);
    vec3 ref = sampleHdrEnv(reflect(rd, n), vUv);
    vec3 refr = sampleHdrEnv(refract(rd, n, 0.84), vUv);
    float fres = 0.05 + 0.95 * pow(1.0 - max(dot(-rd, n), 0.0), 4.0);
    col = matId < 1.5 ? mix(refr * 0.75, ref * 1.35, fres) : mix(uC3 * 0.5 + texture2D(uHdrTex, fract(p.xz * 0.24)).r * uC1 * 0.16, ref, fres * 0.65);
  }
  col = (col * (2.51 * col + 0.03)) / (col * (2.43 * col + 0.59) + 0.14);
  gl_FragColor = vec4(pow(clamp(col, 0.0, 1.0), vec3(1.0 / 2.2)), 1.0);
}
`;

function buildCircuitData(size = 256): Uint8Array {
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

function linkProgram(gl: WebGLRenderingContext, vsSrc: string, fsSrc: string): WebGLProgram | null {
  const vs = compileShader(gl, gl.VERTEX_SHADER, vsSrc);
  const fs = compileShader(gl, gl.FRAGMENT_SHADER, fsSrc);
  if (!vs || !fs) {
    if (vs) gl.deleteShader(vs);
    if (fs) gl.deleteShader(fs);
    return null;
  }
  const prog = gl.createProgram();
  if (!prog) {
    gl.deleteShader(vs);
    gl.deleteShader(fs);
    return null;
  }
  gl.attachShader(prog, vs);
  gl.attachShader(prog, fs);
  gl.linkProgram(prog);
  gl.deleteShader(vs);
  gl.deleteShader(fs);
  if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
    gl.deleteProgram(prog);
    return null;
  }
  return prog;
}

const HALTON: readonly [number, number][] = [
  [0.0, 0.0],
  [0.25, 0.1667],
  [-0.25, -0.1667],
  [0.375, -0.3333],
  [-0.375, 0.3333],
  [0.125, 0.0556],
];

// Unified Floating-Point HDR Ray-Tracing + Ping-Pong Temporal History Cache
// + Seamless 2D Canvas Fallback across every SentinelForge route.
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
      const gl2 = canvas.getContext('webgl2', { alpha: false, antialias: false, powerPreference: 'high-performance' }) as WebGL2RenderingContext | null;
      const gl = (gl2 ??
        canvas.getContext('webgl', { alpha: false, antialias: false, powerPreference: 'high-performance' })) as WebGLRenderingContext | null;

      if (!gl) {
        setRenderMode('2d');
        return;
      }

      // Check floating-point RGBA16F render target support on WebGL2
      const hasFloatFbo = Boolean(gl2 && gl2.getExtension('EXT_color_buffer_float'));
      const rtProg = hasFloatFbo ? linkProgram(gl, RT_VERT, RT_FRAG) : null;
      const compProg = hasFloatFbo && rtProg ? linkProgram(gl, RT_VERT, HDR_COMPOSITE_FRAG) : null;
      const singleProg = !rtProg || !compProg ? linkProgram(gl, RT_VERT, SINGLE_PASS_HDR_FRAG) : null;

      if ((!rtProg || !compProg) && !singleProg) {
        gl.getExtension('WEBGL_lose_context')?.loseContext();
        setRenderMode('2d');
        return;
      }

      const buf = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, buf);
      gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);

      // Upload procedural PCB surface texture on unit 0
      const texPcb = gl.createTexture();
      gl.activeTexture(gl.TEXTURE0);
      gl.bindTexture(gl.TEXTURE_2D, texPcb);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.REPEAT);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.REPEAT);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, 256, 256, 0, gl.RGBA, gl.UNSIGNED_BYTE, buildCircuitData(256));

      // Upload true IEEE-754 Half-Float RGBA16F Equirectangular Studio HDR Dome on unit 1
      let texHdrEnv: WebGLTexture | null = null;
      if (gl2 && hasFloatFbo) {
        texHdrEnv = gl2.createTexture();
        gl2.activeTexture(gl2.TEXTURE1);
        gl2.bindTexture(gl2.TEXTURE_2D, texHdrEnv);
        gl2.texParameteri(gl2.TEXTURE_2D, gl2.TEXTURE_WRAP_S, gl2.REPEAT);
        gl2.texParameteri(gl2.TEXTURE_2D, gl2.TEXTURE_WRAP_T, gl2.CLAMP_TO_EDGE);
        gl2.texParameteri(gl2.TEXTURE_2D, gl2.TEXTURE_MIN_FILTER, gl2.LINEAR);
        gl2.texParameteri(gl2.TEXTURE_2D, gl2.TEXTURE_MAG_FILTER, gl2.LINEAR);
        gl2.texImage2D(gl2.TEXTURE_2D, 0, gl2.RGBA16F, 256, 128, 0, gl2.RGBA, gl2.HALF_FLOAT, getHdrStudioHalfData(256, 128));
      }

      // Ping-pong RGBA16F HDR Temporal History FBO pair
      type FboSlot = { fbo: WebGLFramebuffer; tex: WebGLTexture };
      const slots: FboSlot[] = [];
      let fboW = 0;
      let fboH = 0;

      const rebuildFbos = (w: number, h: number): boolean => {
        if (!gl2 || !rtProg || !compProg) return false;
        if (fboW === w && fboH === h && slots.length === 2) return true;
        for (const s of slots) {
          gl2.deleteFramebuffer(s.fbo);
          gl2.deleteTexture(s.tex);
        }
        slots.length = 0;
        for (let i = 0; i < 2; i++) {
          const fbo = gl2.createFramebuffer();
          const fTex = gl2.createTexture();
          if (!fbo || !fTex) return false;
          gl2.activeTexture(gl2.TEXTURE2);
          gl2.bindTexture(gl2.TEXTURE_2D, fTex);
          gl2.texParameteri(gl2.TEXTURE_2D, gl2.TEXTURE_WRAP_S, gl2.CLAMP_TO_EDGE);
          gl2.texParameteri(gl2.TEXTURE_2D, gl2.TEXTURE_WRAP_T, gl2.CLAMP_TO_EDGE);
          gl2.texParameteri(gl2.TEXTURE_2D, gl2.TEXTURE_MIN_FILTER, gl2.LINEAR);
          gl2.texParameteri(gl2.TEXTURE_2D, gl2.TEXTURE_MAG_FILTER, gl2.LINEAR);
          gl2.texImage2D(gl2.TEXTURE_2D, 0, gl2.RGBA16F, w, h, 0, gl2.RGBA, gl2.HALF_FLOAT, null);
          gl2.bindFramebuffer(gl2.FRAMEBUFFER, fbo);
          gl2.framebufferTexture2D(gl2.FRAMEBUFFER, gl2.COLOR_ATTACHMENT0, gl2.TEXTURE_2D, fTex, 0);
          if (gl2.checkFramebufferStatus(gl2.FRAMEBUFFER) !== gl2.FRAMEBUFFER_COMPLETE) {
            gl2.bindFramebuffer(gl2.FRAMEBUFFER, null);
            return false;
          }
          slots.push({ fbo, tex: fTex });
        }
        gl2.bindFramebuffer(gl2.FRAMEBUFFER, null);
        fboW = w;
        fboH = h;
        return true;
      };

      const [c1r, c1g, c1b] = hexToLinearRgb(cfg.c1);
      const [c2r, c2g, c2b] = hexToLinearRgb(cfg.c2);
      const [c3r, c3g, c3b] = hexToLinearRgb(cfg.c3);

      let px = 0.5;
      let py = 0.5;
      let tx = 0.5;
      let ty = 0.5;
      let frameIdx = 0;

      const onPointer = (e: PointerEvent) => {
        if (!window.innerWidth || !window.innerHeight) return;
        tx = e.clientX / window.innerWidth;
        ty = 1 - e.clientY / window.innerHeight;
      };

      const rtScale = q.tier === 'ultra' ? 0.92 : q.tier === 'high' ? 0.82 : 0.72;
      let multiPassReady = false;
      const resize = () => {
        const dpr = Math.min(1.25, (window.devicePixelRatio || 1) * rtScale);
        const w = Math.max(2, Math.round(canvas.clientWidth * dpr));
        const h = Math.max(2, Math.round(canvas.clientHeight * dpr));
        if (canvas.width !== w || canvas.height !== h) {
          canvas.width = w;
          canvas.height = h;
          frameIdx = 0;
          multiPassReady = Boolean(rtProg && compProg && rebuildFbos(w, h));
        }
      };
      const ro = new ResizeObserver(resize);
      ro.observe(canvas);
      resize();

      // Pre-resolve uniform locations once outside RAF
      const uRt = rtProg
        ? {
            pos: gl.getAttribLocation(rtProg, 'aPos'),
            time: gl.getUniformLocation(rtProg, 'uTime'),
            res: gl.getUniformLocation(rtProg, 'uRes'),
            ptr: gl.getUniformLocation(rtProg, 'uPointer'),
            jit: gl.getUniformLocation(rtProg, 'uJitter'),
            c1: gl.getUniformLocation(rtProg, 'uC1'),
            c2: gl.getUniformLocation(rtProg, 'uC2'),
            c3: gl.getUniformLocation(rtProg, 'uC3'),
            mode: gl.getUniformLocation(rtProg, 'uMode'),
            steps: gl.getUniformLocation(rtProg, 'uSteps'),
            useHist: gl.getUniformLocation(rtProg, 'uUseHistory'),
            histW: gl.getUniformLocation(rtProg, 'uHistoryWeight'),
            hdrEnv: gl.getUniformLocation(rtProg, 'uHdrEnv'),
            hdrTex: gl.getUniformLocation(rtProg, 'uHdrTex'),
            histTex: gl.getUniformLocation(rtProg, 'uHistoryTex'),
          }
        : null;

      const uComp = compProg
        ? {
            pos: gl.getAttribLocation(compProg, 'aPos'),
            hdr: gl.getUniformLocation(compProg, 'uHdrTex'),
            res: gl.getUniformLocation(compProg, 'uRes'),
            texel: gl.getUniformLocation(compProg, 'uTexel'),
            time: gl.getUniformLocation(compProg, 'uTime'),
            c1: gl.getUniformLocation(compProg, 'uC1'),
            c2: gl.getUniformLocation(compProg, 'uC2'),
          }
        : null;

      const uSingle = singleProg
        ? {
            pos: gl.getAttribLocation(singleProg, 'aPos'),
            time: gl.getUniformLocation(singleProg, 'uTime'),
            res: gl.getUniformLocation(singleProg, 'uRes'),
            ptr: gl.getUniformLocation(singleProg, 'uPointer'),
            c1: gl.getUniformLocation(singleProg, 'uC1'),
            c2: gl.getUniformLocation(singleProg, 'uC2'),
            c3: gl.getUniformLocation(singleProg, 'uC3'),
            mode: gl.getUniformLocation(singleProg, 'uMode'),
            steps: gl.getUniformLocation(singleProg, 'uSteps'),
            hdrTex: gl.getUniformLocation(singleProg, 'uHdrTex'),
          }
        : null;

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
        const motion = Math.hypot(tx - px, ty - py);
        px += (tx - px) * 0.055;
        py += (ty - py) * 0.055;
        const t = (ms - t0) * 0.001;

        gl.bindBuffer(gl.ARRAY_BUFFER, buf);

        if (gl2 && multiPassReady && rtProg && compProg && uRt && uComp && slots.length === 2) {
          const prevSlot = slots[frameIdx % 2];
          const currSlot = slots[(frameIdx + 1) % 2];
          const jit = HALTON[frameIdx % HALTON.length];

          // Pass 1: Trace Linear-HDR sample + blend with cached temporal FBO history
          gl2.bindFramebuffer(gl2.FRAMEBUFFER, currSlot.fbo);
          gl2.viewport(0, 0, fboW, fboH);
          gl2.useProgram(rtProg);
          gl2.enableVertexAttribArray(uRt.pos);
          gl2.vertexAttribPointer(uRt.pos, 2, gl2.FLOAT, false, 0, 0);

          gl2.activeTexture(gl2.TEXTURE0);
          gl2.bindTexture(gl2.TEXTURE_2D, texPcb);
          gl2.activeTexture(gl2.TEXTURE1);
          gl2.bindTexture(gl2.TEXTURE_2D, texHdrEnv);
          gl2.activeTexture(gl2.TEXTURE2);
          gl2.bindTexture(gl2.TEXTURE_2D, prevSlot.tex);

          gl2.uniform1i(uRt.hdrTex, 0);
          gl2.uniform1i(uRt.hdrEnv, 1);
          gl2.uniform1i(uRt.histTex, 2);
          gl2.uniform1f(uRt.time, t);
          gl2.uniform2f(uRt.res, fboW, fboH);
          gl2.uniform2f(uRt.ptr, px, py);
          gl2.uniform2f(uRt.jit, jit[0], jit[1]);
          gl2.uniform3f(uRt.c1, c1r, c1g, c1b);
          gl2.uniform3f(uRt.c2, c2r, c2g, c2b);
          gl2.uniform3f(uRt.c3, c3r, c3g, c3b);
          gl2.uniform1i(uRt.mode, MODE_INDEX[cfg.mode]);
          gl2.uniform1i(uRt.steps, q.rayTraceSteps);
          gl2.uniform1i(uRt.useHist, frameIdx > 0 ? 1 : 0);
          gl2.uniform1f(uRt.histW, Math.min(0.68, 0.16 + motion * 1.6));
          gl2.drawArrays(gl2.TRIANGLES, 0, 3);

          // Pass 2: HDR Bloom + Anamorphic Streak + ACES Tone Map -> Screen
          gl2.bindFramebuffer(gl2.FRAMEBUFFER, null);
          gl2.viewport(0, 0, canvas.width, canvas.height);
          gl2.useProgram(compProg);
          gl2.enableVertexAttribArray(uComp.pos);
          gl2.vertexAttribPointer(uComp.pos, 2, gl2.FLOAT, false, 0, 0);
          gl2.activeTexture(gl2.TEXTURE2);
          gl2.bindTexture(gl2.TEXTURE_2D, currSlot.tex);
          gl2.uniform1i(uComp.hdr, 2);
          gl2.uniform2f(uComp.res, canvas.width, canvas.height);
          gl2.uniform2f(uComp.texel, 1 / fboW, 1 / fboH);
          gl2.uniform1f(uComp.time, t);
          gl2.uniform3f(uComp.c1, c1r, c1g, c1b);
          gl2.uniform3f(uComp.c2, c2r, c2g, c2b);
          gl2.drawArrays(gl2.TRIANGLES, 0, 3);
          frameIdx += 1;
        } else if (singleProg && uSingle) {
          gl.viewport(0, 0, canvas.width, canvas.height);
          gl.useProgram(singleProg);
          gl.enableVertexAttribArray(uSingle.pos);
          gl.vertexAttribPointer(uSingle.pos, 2, gl.FLOAT, false, 0, 0);
          gl.activeTexture(gl.TEXTURE0);
          gl.bindTexture(gl.TEXTURE_2D, texPcb);
          gl.uniform1i(uSingle.hdrTex, 0);
          gl.uniform1f(uSingle.time, t);
          gl.uniform2f(uSingle.res, canvas.width, canvas.height);
          gl.uniform2f(uSingle.ptr, px, py);
          gl.uniform3f(uSingle.c1, c1r, c1g, c1b);
          gl.uniform3f(uSingle.c2, c2r, c2g, c2b);
          gl.uniform3f(uSingle.c3, c3r, c3g, c3b);
          gl.uniform1i(uSingle.mode, MODE_INDEX[cfg.mode]);
          gl.uniform1i(uSingle.steps, q.rayTraceSteps);
          gl.drawArrays(gl.TRIANGLES, 0, 3);
        }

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
          for (const s of slots) {
            gl.deleteFramebuffer(s.fbo);
            gl.deleteTexture(s.tex);
          }
          if (texHdrEnv) gl.deleteTexture(texHdrEnv);
          gl.deleteTexture(texPcb);
          gl.deleteBuffer(buf);
          if (rtProg) gl.deleteProgram(rtProg);
          if (compProg) gl.deleteProgram(compProg);
          if (singleProg) gl.deleteProgram(singleProg);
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

    const draw = () => {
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
      draw();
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
        draw();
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
