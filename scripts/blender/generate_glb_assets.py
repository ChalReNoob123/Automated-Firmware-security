#!/usr/bin/env python3
"""
Pure Python + NumPy Binary glTF 2.0 (.glb) PBR & Animated Asset Compiler.

Builds spec-compliant glTF 2.0 binary assets matching scripts/blender/*.py
so SentinelForge renders realistic multi-part beveled PBR hardware twins and
custom animated 3D UI elements immediately in Three.js GLTFLoader — even on
machines without Blender installed.

Outputs (apps/web/public/models/):
  Hardware Twins:
    gateway-pcb.glb, silicon-die.glb, sdr-rf.glb,
    ecu-glitch.glb, tpm-enclave.glb, fido-uefi.glb
  Custom Animated 3D UI Elements:
    ui-shield-beacon.glb, ui-radar-gyro.glb, ui-status-orb.glb
"""

from __future__ import annotations

import json
import math
import struct
from pathlib import Path
from typing import Any

import numpy as np


# ─────────────────────────────────────────────────────────────────────────────
# Minimal Spec-Compliant Binary glTF 2.0 (.glb) Builder
# ─────────────────────────────────────────────────────────────────────────────

class GlbBuilder:
    def __init__(self) -> None:
        self.buffer = bytearray()
        self.buffer_views: list[dict[str, Any]] = []
        self.accessors: list[dict[str, Any]] = []
        self.materials: list[dict[str, Any]] = []
        self.meshes: list[dict[str, Any]] = []
        self.nodes: list[dict[str, Any]] = []
        self.animations: list[dict[str, Any]] = []
        self.scene_nodes: list[int] = []

    def _append_bytes(self, raw: bytes, target: int | None = None) -> int:
        # 4-byte alignment per glTF 2.0 spec
        pad = (4 - (len(self.buffer) % 4)) % 4
        if pad:
            self.buffer.extend(b"\x00" * pad)
        offset = len(self.buffer)
        self.buffer.extend(raw)
        bv: dict[str, Any] = {"buffer": 0, "byteOffset": offset, "byteLength": len(raw)}
        if target is not None:
            bv["target"] = target
        self.buffer_views.append(bv)
        return len(self.buffer_views) - 1

    def _add_accessor(self, arr: np.ndarray, comp_type: int, acc_type: str, target: int | None = None, minmax: bool = False) -> int:
        raw = np.ascontiguousarray(arr).tobytes()
        bv_idx = self._append_bytes(raw, target=target)
        acc: dict[str, Any] = {
            "bufferView": bv_idx,
            "componentType": comp_type,
            "count": int(arr.shape[0]),
            "type": acc_type,
        }
        if minmax:
            if arr.ndim == 1:
                acc["min"] = [float(np.min(arr))]
                acc["max"] = [float(np.max(arr))]
            else:
                acc["min"] = [float(x) for x in np.min(arr, axis=0)]
                acc["max"] = [float(x) for x in np.max(arr, axis=0)]
        self.accessors.append(acc)
        return len(self.accessors) - 1

    def add_material(
        self,
        name: str,
        base_color: tuple[float, float, float, float],
        metallic: float = 0.5,
        roughness: float = 0.35,
        emissive: tuple[float, float, float] | None = None,
        alpha_blend: bool = False,
    ) -> int:
        mat: dict[str, Any] = {
            "name": name,
            "pbrMetallicRoughness": {
                "baseColorFactor": [float(c) for c in base_color],
                "metallicFactor": float(metallic),
                "roughnessFactor": float(roughness),
            },
        }
        if emissive is not None:
            mat["emissiveFactor"] = [float(e) for e in emissive]
        if alpha_blend:
            mat["alphaMode"] = "BLEND"
        self.materials.append(mat)
        return len(self.materials) - 1

    def add_mesh(self, name: str, positions: np.ndarray, normals: np.ndarray, indices: np.ndarray, mat_idx: int) -> int:
        pos = np.asarray(positions, dtype=np.float32)
        nrm = np.asarray(normals, dtype=np.float32)
        idx = np.asarray(indices, dtype=np.uint32).reshape(-1)
        pos_acc = self._add_accessor(pos, 5126, "VEC3", target=34962, minmax=True)
        nrm_acc = self._add_accessor(nrm, 5126, "VEC3", target=34962)
        idx_acc = self._add_accessor(idx, 5125, "SCALAR", target=34963)
        self.meshes.append({
            "name": name,
            "primitives": [{
                "attributes": {"POSITION": pos_acc, "NORMAL": nrm_acc},
                "indices": idx_acc,
                "material": mat_idx,
            }],
        })
        return len(self.meshes) - 1

    def add_node(
        self,
        name: str,
        mesh_idx: int | None = None,
        translation: tuple[float, float, float] | None = None,
        rotation_xyzw: tuple[float, float, float, float] | None = None,
        scale: tuple[float, float, float] | None = None,
        children: list[int] | None = None,
        parent: int | None = None,
    ) -> int:
        node: dict[str, Any] = {"name": name}
        if mesh_idx is not None:
            node["mesh"] = mesh_idx
        if translation is not None:
            node["translation"] = [float(x) for x in translation]
        if rotation_xyzw is not None:
            node["rotation"] = [float(x) for x in rotation_xyzw]
        if scale is not None:
            node["scale"] = [float(x) for x in scale]
        if children:
            node["children"] = children
        idx = len(self.nodes)
        self.nodes.append(node)
        if parent is not None:
            self.nodes[parent].setdefault("children", []).append(idx)
        else:
            self.scene_nodes.append(idx)
        return idx

    def add_spin_animation(self, name: str, node_idx: int, axis: tuple[float, float, float], duration: float = 6.0, turns: float = 1.0, steps: int = 24) -> None:
        ax = np.asarray(axis, dtype=np.float64)
        ax = ax / (np.linalg.norm(ax) + 1e-12)
        times = np.linspace(0.0, duration, steps + 1, dtype=np.float32)
        quats = np.zeros((steps + 1, 4), dtype=np.float32)
        for i, t in enumerate(times):
            angle = (t / duration) * math.pi * 2.0 * turns
            s = math.sin(angle * 0.5)
            quats[i] = [ax[0] * s, ax[1] * s, ax[2] * s, math.cos(angle * 0.5)]
        t_acc = self._add_accessor(times, 5126, "SCALAR", minmax=True)
        q_acc = self._add_accessor(quats, 5126, "VEC4")
        self.animations.append({
            "name": name,
            "samplers": [{"input": t_acc, "interpolation": "LINEAR", "output": q_acc}],
            "channels": [{"sampler": 0, "target": {"node": node_idx, "path": "rotation"}}],
        })

    def add_bob_animation(self, name: str, node_idx: int, base_y: float, amp: float = 0.08, duration: float = 4.0, steps: int = 24, x: float = 0.0, z: float = 0.0) -> None:
        times = np.linspace(0.0, duration, steps + 1, dtype=np.float32)
        trans = np.zeros((steps + 1, 3), dtype=np.float32)
        for i, t in enumerate(times):
            y = base_y + math.sin((t / duration) * math.pi * 2.0) * amp
            trans[i] = [x, y, z]
        t_acc = self._add_accessor(times, 5126, "SCALAR", minmax=True)
        v_acc = self._add_accessor(trans, 5126, "VEC3")
        self.animations.append({
            "name": name,
            "samplers": [{"input": t_acc, "interpolation": "LINEAR", "output": v_acc}],
            "channels": [{"sampler": 0, "target": {"node": node_idx, "path": "translation"}}],
        })

    def write(self, path: Path) -> int:
        # Merge multiple animations into one named clip ("Default") for clean mixer.clipAction playback
        gltf: dict[str, Any] = {
            "asset": {"version": "2.0", "generator": "SentinelForge Blender-Compatible glTF 2.0 Compiler"},
            "scene": 0,
            "scenes": [{"nodes": self.scene_nodes}],
            "nodes": self.nodes,
            "meshes": self.meshes,
            "materials": self.materials,
            "accessors": self.accessors,
            "bufferViews": self.buffer_views,
            "buffers": [{"byteLength": len(self.buffer)}],
        }
        if self.animations:
            samplers: list[dict[str, Any]] = []
            channels: list[dict[str, Any]] = []
            for anim in self.animations:
                offset = len(samplers)
                samplers.extend(anim["samplers"])
                for ch in anim["channels"]:
                    channels.append({
                        "sampler": ch["sampler"] + offset,
                        "target": ch["target"],
                    })
            gltf["animations"] = [{"name": "AutoTour", "samplers": samplers, "channels": channels}]

        json_bytes = json.dumps(gltf, separators=(",", ":")).encode("utf-8")
        j_pad = (4 - (len(json_bytes) % 4)) % 4
        if j_pad:
            json_bytes += b" " * j_pad

        bin_bytes = bytes(self.buffer)
        b_pad = (4 - (len(bin_bytes) % 4)) % 4
        if b_pad:
            bin_bytes += b"\x00" * b_pad

        total_len = 12 + 8 + len(json_bytes) + 8 + len(bin_bytes)
        out = bytearray()
        out.extend(struct.pack("<III", 0x46546C67, 2, total_len))  # magic "glTF", version 2
        out.extend(struct.pack("<II", len(json_bytes), 0x4E4F534A))  # "JSON"
        out.extend(json_bytes)
        out.extend(struct.pack("<II", len(bin_bytes), 0x004E4942))  # "BIN\0"
        out.extend(bin_bytes)

        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(bytes(out))
        return len(out)


# ─────────────────────────────────────────────────────────────────────────────
# Procedural PBR Geometry Primitives (Flat & Smooth Normals, Proper Winding)
# ─────────────────────────────────────────────────────────────────────────────

def box_geo(sx: float, sy: float, sz: float) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    hx, hy, hz = sx * 0.5, sy * 0.5, sz * 0.5
    faces = [
        ((0, 0, 1), [(-hx, -hy, hz), (hx, -hy, hz), (hx, hy, hz), (-hx, hy, hz)]),
        ((0, 0, -1), [(hx, -hy, -hz), (-hx, -hy, -hz), (-hx, hy, -hz), (hx, hy, -hz)]),
        ((1, 0, 0), [(hx, -hy, hz), (hx, -hy, -hz), (hx, hy, -hz), (hx, hy, hz)]),
        ((-1, 0, 0), [(-hx, -hy, -hz), (-hx, -hy, hz), (-hx, hy, hz), (-hx, hy, -hz)]),
        ((0, 1, 0), [(-hx, hy, hz), (hx, hy, hz), (hx, hy, -hz), (-hx, hy, -hz)]),
        ((0, -1, 0), [(-hx, -hy, -hz), (hx, -hy, -hz), (hx, -hy, hz), (-hx, -hy, hz)]),
    ]
    pos, nrm, idx = [], [], []
    for fi, (n, verts) in enumerate(faces):
        base = fi * 4
        pos.extend(verts)
        nrm.extend([n] * 4)
        idx.extend([base, base + 1, base + 2, base, base + 2, base + 3])
    return np.array(pos, np.float32), np.array(nrm, np.float32), np.array(idx, np.uint32)


def cylinder_geo(r_top: float, r_bot: float, height: float, segs: int = 24) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    hy = height * 0.5
    pos, nrm, idx = [], [], []
    slope = (r_bot - r_top) / max(height, 1e-6)
    # Side wall
    for i in range(segs + 1):
        a = (i / segs) * math.pi * 2.0
        ca, sa = math.cos(a), math.sin(a)
        nl = math.sqrt(1.0 + slope * slope)
        nx, ny, nz = ca / nl, slope / nl, sa / nl
        pos.append((r_top * ca, hy, r_top * sa))
        nrm.append((nx, ny, nz))
        pos.append((r_bot * ca, -hy, r_bot * sa))
        nrm.append((nx, ny, nz))
    for i in range(segs):
        b = i * 2
        idx.extend([b, b + 2, b + 1, b + 1, b + 2, b + 3])

    # Top cap
    tc = len(pos)
    pos.append((0.0, hy, 0.0))
    nrm.append((0.0, 1.0, 0.0))
    for i in range(segs + 1):
        a = (i / segs) * math.pi * 2.0
        pos.append((r_top * math.cos(a), hy, r_top * math.sin(a)))
        nrm.append((0.0, 1.0, 0.0))
    for i in range(segs):
        idx.extend([tc, tc + i + 2, tc + i + 1])

    # Bottom cap
    bc = len(pos)
    pos.append((0.0, -hy, 0.0))
    nrm.append((0.0, -1.0, 0.0))
    for i in range(segs + 1):
        a = (i / segs) * math.pi * 2.0
        pos.append((r_bot * math.cos(a), -hy, r_bot * math.sin(a)))
        nrm.append((0.0, -1.0, 0.0))
    for i in range(segs):
        idx.extend([bc, bc + i + 1, bc + i + 2])

    return np.array(pos, np.float32), np.array(nrm, np.float32), np.array(idx, np.uint32)


def torus_geo(major: float, minor: float, u_segs: int = 48, v_segs: int = 12) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    pos, nrm, idx = [], [], []
    for i in range(u_segs + 1):
        u = (i / u_segs) * math.pi * 2.0
        cu, su = math.cos(u), math.sin(u)
        for j in range(v_segs + 1):
            v = (j / v_segs) * math.pi * 2.0
            cv, sv = math.cos(v), math.sin(v)
            rr = major + minor * cv
            pos.append((rr * cu, minor * sv, rr * su))
            nrm.append((cv * cu, sv, cv * su))
    row = v_segs + 1
    for i in range(u_segs):
        for j in range(v_segs):
            a = i * row + j
            b = (i + 1) * row + j
            idx.extend([a, a + 1, b, b, a + 1, b + 1])
    return np.array(pos, np.float32), np.array(nrm, np.float32), np.array(idx, np.uint32)


def octa_geo(radius: float = 0.5) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    verts = np.array([
        (0, radius, 0), (radius, 0, 0), (0, 0, radius),
        (-radius, 0, 0), (0, 0, -radius), (0, -radius, 0),
    ], dtype=np.float32)
    tris = [
        (0, 2, 1), (0, 3, 2), (0, 4, 3), (0, 1, 4),
        (5, 1, 2), (5, 2, 3), (5, 3, 4), (5, 4, 1),
    ]
    pos, nrm, idx = [], [], []
    for ti, (a, b, c) in enumerate(tris):
        va, vb, vc = verts[a], verts[b], verts[c]
        n = np.cross(vb - va, vc - va)
        n = n / (np.linalg.norm(n) + 1e-12)
        pos.extend([va, vb, vc])
        nrm.extend([n, n, n])
        base = ti * 3
        idx.extend([base, base + 1, base + 2])
    return np.array(pos, np.float32), np.array(nrm, np.float32), np.array(idx, np.uint32)


def quat_from_euler(rx: float, ry: float, rz: float) -> tuple[float, float, float, float]:
    cx, sx = math.cos(rx * 0.5), math.sin(rx * 0.5)
    cy, sy = math.cos(ry * 0.5), math.sin(ry * 0.5)
    cz, sz = math.cos(rz * 0.5), math.sin(rz * 0.5)
    return (
        sx * cy * cz - cx * sy * sz,
        cx * sy * cz + sx * cy * sz,
        cx * cy * sz - sx * sy * cz,
        cx * cy * cz + sx * sy * sz,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Asset Builders: 6 Hardware Twins + 3 Custom Animated 3D UI Elements
# ─────────────────────────────────────────────────────────────────────────────

def build_gateway_pcb(out_dir: Path) -> int:
    b = GlbBuilder()
    m_pcb = b.add_material("PCB_SolderMask", (0.03, 0.13, 0.22, 1.0), metallic=0.28, roughness=0.34)
    m_edge = b.add_material("PCB_Trim", (0.08, 0.22, 0.34, 1.0), metallic=0.72, roughness=0.24)
    m_alu = b.add_material("Brushed_Alu", (0.16, 0.22, 0.30, 1.0), metallic=0.92, roughness=0.22)
    m_gold = b.add_material("ENIG_Gold", (0.90, 0.72, 0.22, 1.0), metallic=0.98, roughness=0.14)
    m_steel = b.add_material("Shield_Steel", (0.38, 0.45, 0.54, 1.0), metallic=0.95, roughness=0.19)
    m_cyan = b.add_material("Trace_Cyan", (0.13, 0.83, 0.93, 1.0), metallic=0.35, roughness=0.16, emissive=(0.12, 0.72, 0.86))
    m_violet = b.add_material("Trace_Violet", (0.66, 0.33, 0.97, 1.0), metallic=0.35, roughness=0.18, emissive=(0.52, 0.24, 0.82))

    # Multi-layer PCB slab + machined chamfer frame
    b.add_node("PCB_Slab", b.add_mesh("PCB_Slab", *box_geo(3.2, 0.12, 2.05), m_pcb), (0, -0.14, 0))
    b.add_node("PCB_Border_F", b.add_mesh("BorderF", *box_geo(3.24, 0.06, 0.04), m_edge), (0, -0.14, 1.03))
    b.add_node("PCB_Border_B", b.add_mesh("BorderB", *box_geo(3.24, 0.06, 0.04), m_edge), (0, -0.14, -1.03))

    # Corner gold mounting standoffs
    stand_mesh = b.add_mesh("Standoff", *cylinder_geo(0.08, 0.095, 0.22, 16), m_gold)
    for sx in (-1.42, 1.42):
        for sz in (-0.86, 0.86):
            b.add_node(f"Standoff_{sx}_{sz}", stand_mesh, (sx, -0.16, sz))

    # High-speed glowing differential bus rails
    rail_c = b.add_mesh("RailCyan", *box_geo(2.65, 0.02, 0.042), m_cyan)
    rail_v = b.add_mesh("RailViolet", *box_geo(2.65, 0.02, 0.042), m_violet)
    for i, z in enumerate((-0.62, -0.26, 0.22, 0.62)):
        b.add_node(f"BusRail_{i}", rail_c if i % 2 == 0 else rail_v, (0, -0.07, z))

    # Shielded RJ45 / USB-C I/O port cages
    io_mesh = b.add_mesh("IOCage", *box_geo(0.38, 0.26, 0.36), m_steel)
    for i, z in enumerate((-0.55, 0.0, 0.55)):
        b.add_node(f"IOPort_{i}", io_mesh, (1.42, 0.04, z))

    # Dual-row JTAG / UART gold pin array
    pin_mesh = b.add_mesh("JtagPin", *cylinder_geo(0.018, 0.018, 0.28, 10), m_gold)
    for idx in range(10):
        col, row = idx % 5, idx // 5
        b.add_node(f"JtagPin_{idx}", pin_mesh, (-1.12 + (col - 2) * 0.13, 0.04, 0.54 + (row - 0.5) * 0.14))

    # SoC substrate + finned aluminum heatsink
    b.add_node("SoC_Die_Base", b.add_mesh("SoCBase", *box_geo(0.96, 0.12, 0.96), m_alu), (0.06, -0.01, -0.04))
    fin_mesh = b.add_mesh("Fin", *box_geo(0.88, 0.22, 0.045), m_alu)
    for k in range(7):
        b.add_node(f"Fin_{k}", fin_mesh, (0.06, 0.16, -0.37 + k * 0.11))

    # Spinning cooling fan hub & 5 cyan emissive blades
    fan_root = b.add_node("Fan_Rotor", b.add_mesh("FanHub", *cylinder_geo(0.11, 0.12, 0.08, 18), m_steel), (0.06, 0.31, -0.04))
    blade_mesh = b.add_mesh("FanBlade", *box_geo(0.34, 0.025, 0.085), m_cyan)
    for i in range(5):
        ang = (i / 5.0) * math.pi * 2.0
        b.add_node(
            f"Blade_{i}",
            blade_mesh,
            (math.cos(ang) * 0.21, 0.0, math.sin(ang) * 0.21),
            rotation_xyzw=quat_from_euler(0.28, -ang, 0.0),
            parent=fan_root,
        )
    b.add_spin_animation("FanSpin", fan_root, (0, 1, 0), duration=3.0, turns=2.0)

    halo = b.add_node("Telemetry_Halo", b.add_mesh("Halo", *torus_geo(2.05, 0.018, 56, 12), m_cyan), (0, -0.34, 0))
    b.add_spin_animation("HaloSpin", halo, (0, 1, 0), duration=8.0, turns=1.0)
    return b.write(out_dir / "gateway-pcb.glb")


def build_silicon_die(out_dir: Path) -> int:
    b = GlbBuilder()
    m_sub = b.add_material("Ceramic_Sub", (0.05, 0.09, 0.16, 1.0), metallic=0.35, roughness=0.38)
    m_si = b.add_material("Silicon_Mirror", (0.18, 0.28, 0.42, 1.0), metallic=0.96, roughness=0.11)
    m_gold = b.add_material("Bond_Gold", (0.94, 0.75, 0.22, 1.0), metallic=0.99, roughness=0.12)
    m_cyan = b.add_material("Die_Laser", (0.15, 0.85, 0.98, 1.0), metallic=0.3, roughness=0.15, emissive=(0.14, 0.76, 0.92))
    m_vio = b.add_material("Die_Bank", (0.66, 0.33, 0.97, 1.0), metallic=0.4, roughness=0.18, emissive=(0.48, 0.22, 0.78))

    b.add_node("Carrier", b.add_mesh("Carrier", *box_geo(2.55, 0.18, 2.55), m_sub), (0, -0.18, 0))
    b.add_node("SiliconCore", b.add_mesh("SiCore", *box_geo(1.36, 0.14, 1.36), m_si), (0, 0.0, 0))
    core_glow = b.add_node("LogicMatrix", b.add_mesh("Matrix", *box_geo(0.84, 0.05, 0.84), m_cyan), (0, 0.11, 0))
    b.add_bob_animation("DiePulse", core_glow, 0.12, amp=0.05, duration=3.5)

    # Perimeter BGA solder balls
    ball_mesh = b.add_mesh("BgaBall", *cylinder_geo(0.05, 0.055, 0.1, 12), m_gold)
    for i in range(-4, 5):
        for j in range(-4, 5):
            if abs(i) == 4 or abs(j) == 4:
                b.add_node(f"BGA_{i}_{j}", ball_mesh, (i * 0.24, -0.32, j * 0.24))

    # Gold bond wires fanning out from silicon die
    wire_mesh = b.add_mesh("BondWire", *cylinder_geo(0.012, 0.012, 0.56, 8), m_gold)
    for i in range(6):
        off = -0.5 + i * 0.2
        b.add_node(f"WireN_{i}", wire_mesh, (off, 0.02, -0.84), rotation_xyzw=quat_from_euler(1.3, 0, 0))
        b.add_node(f"WireS_{i}", wire_mesh, (off, 0.02, 0.84), rotation_xyzw=quat_from_euler(-1.3, 0, 0))
        b.add_node(f"WireE_{i}", wire_mesh, (0.84, 0.02, off), rotation_xyzw=quat_from_euler(0, 0, -1.3))
        b.add_node(f"WireW_{i}", wire_mesh, (-0.84, 0.02, off), rotation_xyzw=quat_from_euler(0, 0, 1.3))

    ring = b.add_node("Faraday_Ring", b.add_mesh("FaradayRing", *torus_geo(1.75, 0.022, 56, 12), m_vio), (0, 0.28, 0))
    b.add_spin_animation("FaradaySpin", ring, (0, 1, 0), duration=7.0, turns=-1.0)
    return b.write(out_dir / "silicon-die.glb")


def build_sdr_rf(out_dir: Path) -> int:
    b = GlbBuilder()
    m_body = b.add_material("RF_Chassis", (0.07, 0.10, 0.16, 1.0), metallic=0.88, roughness=0.24)
    m_can = b.add_material("RF_ShieldCan", (0.34, 0.42, 0.52, 1.0), metallic=0.95, roughness=0.18)
    m_gold = b.add_material("SMA_Gold", (0.94, 0.72, 0.20, 1.0), metallic=0.99, roughness=0.14)
    m_ant = b.add_material("Ant_Carbon", (0.12, 0.14, 0.18, 1.0), metallic=0.45, roughness=0.45)
    m_vio = b.add_material("Wave_Violet", (0.66, 0.33, 0.97, 1.0), metallic=0.35, roughness=0.18, emissive=(0.56, 0.26, 0.88))
    m_cyan = b.add_material("Wave_Cyan", (0.13, 0.83, 0.93, 1.0), metallic=0.35, roughness=0.18, emissive=(0.12, 0.72, 0.86))

    b.add_node("Chassis", b.add_mesh("Chassis", *box_geo(2.45, 0.36, 1.55), m_body), (0, -0.1, 0))
    b.add_node("RF_Can_A", b.add_mesh("CanA", *box_geo(0.85, 0.16, 0.95), m_can), (-0.52, 0.16, 0.0))
    b.add_node("RF_Can_B", b.add_mesh("CanB", *box_geo(0.72, 0.16, 0.95), m_can), (0.55, 0.16, 0.0))

    sma_mesh = b.add_mesh("SMABulkhead", *cylinder_geo(0.08, 0.08, 0.26, 18), m_gold)
    ant_mesh = b.add_mesh("AntennaMast", *cylinder_geo(0.036, 0.055, 1.25, 16), m_ant)
    tip_mesh = b.add_mesh("AntennaTip", *octa_geo(0.075), m_cyan)
    for i, x in enumerate((-0.78, 0.78)):
        b.add_node(f"SMA_{i}", sma_mesh, (x, 0.08, -0.82), rotation_xyzw=quat_from_euler(math.pi * 0.5, 0, 0))
        b.add_node(f"Ant_{i}", ant_mesh, (x, 0.62, -0.94))
        tip = b.add_node(f"Tip_{i}", tip_mesh, (x, 1.28, -0.94))
        b.add_spin_animation(f"TipSpin_{i}", tip, (0, 1, 0), duration=3.0, turns=1.0)

    w1 = b.add_node("Wave_Outer", b.add_mesh("Wave1", *torus_geo(1.65, 0.022, 56, 12), m_vio), (0, 0.52, 0))
    w2 = b.add_node("Wave_Inner", b.add_mesh("Wave2", *torus_geo(1.22, 0.018, 48, 12), m_cyan), (0, 0.72, 0))
    b.add_spin_animation("Wave1Spin", w1, (0, 1, 0), duration=6.0, turns=1.0)
    b.add_spin_animation("Wave2Spin", w2, (0, 1, 0), duration=5.0, turns=-1.0)
    return b.write(out_dir / "sdr-rf.glb")


def build_ecu_glitch(out_dir: Path) -> int:
    b = GlbBuilder()
    m_alu = b.add_material("ECU_Housing", (0.14, 0.17, 0.24, 1.0), metallic=0.92, roughness=0.25)
    m_pcb = b.add_material("ECU_PCB", (0.04, 0.14, 0.12, 1.0), metallic=0.35, roughness=0.36)
    m_cu = b.add_material("Copper_Rail", (0.85, 0.45, 0.20, 1.0), metallic=0.96, roughness=0.2)
    m_amber = b.add_material("Glitch_Amber", (0.96, 0.62, 0.08, 1.0), metallic=0.4, roughness=0.16, emissive=(0.92, 0.48, 0.04))
    m_rose = b.add_material("Laser_Rose", (0.96, 0.25, 0.37, 1.0), metallic=0.3, roughness=0.14, emissive=(0.92, 0.18, 0.28))

    b.add_node("HousingBase", b.add_mesh("Base", *box_geo(2.6, 0.24, 1.85), m_alu), (0, -0.22, 0))
    b.add_node("InnerPCB", b.add_mesh("PCB", *box_geo(2.2, 0.08, 1.48), m_pcb), (0, -0.05, 0))
    b.add_node("BGATarget", b.add_mesh("BGA", *box_geo(0.82, 0.12, 0.82), m_alu), (0, 0.06, 0))
    b.add_node("ShuntRail", b.add_mesh("Shunt", *box_geo(1.9, 0.08, 0.12), m_cu), (0, 0.04, 0.64))

    # Optical glitch lens gantry overhead
    b.add_node("Gantry", b.add_mesh("Gantry", *cylinder_geo(0.24, 0.12, 0.42, 24), m_alu), (0, 0.92, 0))
    beam = b.add_node("LaserBeam", b.add_mesh("Beam", *cylinder_geo(0.035, 0.075, 0.68, 16), m_rose), (0, 0.44, 0))
    b.add_bob_animation("BeamPulse", beam, 0.44, amp=0.06, duration=2.4)

    halo = b.add_node("Crowbar_Halo", b.add_mesh("Halo", *torus_geo(1.48, 0.02, 56, 12), m_amber), (0, 0.12, 0))
    b.add_spin_animation("HaloSpin", halo, (0, 1, 0), duration=6.5, turns=1.0)
    return b.write(out_dir / "ecu-glitch.glb")


def build_tpm_enclave(out_dir: Path) -> int:
    b = GlbBuilder()
    m_blade = b.add_material("Enclave_Blade", (0.06, 0.10, 0.18, 1.0), metallic=0.86, roughness=0.22)
    m_gold = b.add_material("Edge_Gold", (0.94, 0.74, 0.22, 1.0), metallic=0.98, roughness=0.14)
    m_sapphire = b.add_material("Sapphire_Vault", (0.14, 0.48, 0.88, 0.46), metallic=0.25, roughness=0.08, emissive=(0.06, 0.24, 0.45), alpha_blend=True)
    m_em = b.add_material("RoT_Emerald", (0.20, 0.83, 0.60, 1.0), metallic=0.45, roughness=0.14, emissive=(0.14, 0.76, 0.50))

    b.add_node("Blade", b.add_mesh("Blade", *box_geo(2.4, 0.14, 1.8), m_blade), (0, -0.22, 0))
    finger_mesh = b.add_mesh("GoldFinger", *box_geo(0.08, 0.04, 0.24), m_gold)
    for i in range(-6, 7):
        b.add_node(f"Finger_{i}", finger_mesh, (i * 0.14, -0.14, 0.88))

    core = b.add_node("RoT_Crystal", b.add_mesh("Crystal", *octa_geo(0.42), m_em), (0, 0.34, 0))
    b.add_spin_animation("CoreSpin", core, (0, 1, 0), duration=4.5, turns=1.0)
    b.add_bob_animation("CoreBob", core, 0.34, amp=0.08, duration=3.0)

    b.add_node("Sapphire_Shell", b.add_mesh("Shell", *box_geo(1.06, 0.78, 1.06), m_sapphire), (0, 0.28, 0))
    ring = b.add_node("Shield_Ring", b.add_mesh("ShieldRing", *torus_geo(1.52, 0.022, 56, 12), m_em), (0, 0.28, 0), rotation_xyzw=quat_from_euler(0.42, 0, 0.2))
    b.add_spin_animation("RingSpin", ring, (0, 1, 0), duration=7.5, turns=-1.0)
    return b.write(out_dir / "tpm-enclave.glb")


def build_fido_uefi(out_dir: Path) -> int:
    b = GlbBuilder()
    m_dock = b.add_material("UEFI_Dock", (0.09, 0.12, 0.20, 1.0), metallic=0.88, roughness=0.22)
    m_sock = b.add_material("ZIF_Socket", (0.20, 0.26, 0.36, 1.0), metallic=0.82, roughness=0.26)
    m_gold = b.add_material("FIDO_Gold", (0.94, 0.74, 0.20, 1.0), metallic=0.98, roughness=0.12)
    m_cyan = b.add_material("Touch_Cyan", (0.13, 0.83, 0.93, 1.0), metallic=0.4, roughness=0.14, emissive=(0.12, 0.76, 0.88))
    m_em = b.add_material("P256_Emerald", (0.20, 0.83, 0.60, 1.0), metallic=0.4, roughness=0.16, emissive=(0.14, 0.72, 0.48))

    b.add_node("Dock", b.add_mesh("Dock", *box_geo(1.9, 0.34, 1.48), m_dock), (0.48, -0.18, 0))
    b.add_node("Socket", b.add_mesh("Socket", *box_geo(0.86, 0.18, 0.86), m_sock), (0.62, 0.08, 0))

    # FIDO2 key sliding cleanly in gentle hover animation
    key_root = b.add_node("FIDO_Key", b.add_mesh("KeyBody", *box_geo(1.16, 0.16, 0.56), m_dock), (-0.65, 0.1, 0))
    b.add_node("KeyPlug", b.add_mesh("KeyPlug", *box_geo(0.32, 0.11, 0.34), m_gold), (0.68, 0.0, 0), parent=key_root)
    b.add_node("TouchPad", b.add_mesh("TouchPad", *cylinder_geo(0.14, 0.14, 0.05, 24), m_cyan), (-0.08, 0.1, 0), parent=key_root)
    b.add_bob_animation("KeyFloat", key_root, 0.1, amp=0.06, duration=3.2, x=-0.65)

    halo = b.add_node("P256_Ring", b.add_mesh("P256Ring", *torus_geo(1.22, 0.022, 56, 12), m_em), (0.48, 0.34, 0), rotation_xyzw=quat_from_euler(0.28, 0, 0))
    b.add_spin_animation("P256Spin", halo, (0, 1, 0), duration=6.0, turns=1.0)
    return b.write(out_dir / "fido-uefi.glb")


def build_ui_shield_beacon(out_dir: Path) -> int:
    b = GlbBuilder()
    m_slate = b.add_material("UI_Slate", (0.08, 0.13, 0.24, 1.0), metallic=0.9, roughness=0.22)
    m_cyan = b.add_material("UI_Cyan", (0.13, 0.83, 0.93, 1.0), metallic=0.5, roughness=0.14, emissive=(0.14, 0.78, 0.92))
    m_vio = b.add_material("UI_Violet", (0.66, 0.33, 0.97, 1.0), metallic=0.5, roughness=0.18, emissive=(0.54, 0.24, 0.86))

    crest = b.add_node("HexCrest", b.add_mesh("HexCrest", *cylinder_geo(0.68, 0.56, 0.16, 6), m_slate), (0, 0, 0), rotation_xyzw=quat_from_euler(math.pi * 0.5, 0, 0))
    core = b.add_node("BeaconCore", b.add_mesh("BeaconCore", *octa_geo(0.32), m_cyan), (0, 0, 0.12))
    ring_a = b.add_node("RingA", b.add_mesh("RingA", *torus_geo(0.95, 0.032, 48, 12), m_cyan), (0, 0, 0))
    ring_b = b.add_node("RingB", b.add_mesh("RingB", *torus_geo(1.16, 0.022, 48, 12), m_vio), (0, 0, 0), rotation_xyzw=quat_from_euler(math.pi * 0.35, 0, 0))
    b.add_spin_animation("CrestSpin", crest, (0, 1, 0), duration=9.0, turns=1.0)
    b.add_spin_animation("CoreSpin", core, (0, 1, 0), duration=3.5, turns=1.0)
    b.add_spin_animation("RingASpin", ring_a, (1, 0.3, 0), duration=5.5, turns=1.0)
    b.add_spin_animation("RingBSpin", ring_b, (0, 1, 0.4), duration=7.0, turns=-1.0)
    return b.write(out_dir / "ui-shield-beacon.glb")


def build_ui_radar_gyro(out_dir: Path) -> int:
    b = GlbBuilder()
    m_cyan = b.add_material("Gyro_Cyan", (0.13, 0.83, 0.93, 1.0), metallic=0.6, roughness=0.16, emissive=(0.12, 0.74, 0.88))
    m_vio = b.add_material("Gyro_Violet", (0.66, 0.33, 0.97, 1.0), metallic=0.6, roughness=0.16, emissive=(0.56, 0.24, 0.88))
    m_em = b.add_material("Gyro_Emerald", (0.20, 0.83, 0.60, 1.0), metallic=0.5, roughness=0.14, emissive=(0.16, 0.78, 0.52))

    r1 = b.add_node("GyroOuter", b.add_mesh("Outer", *torus_geo(1.05, 0.036, 48, 12), m_cyan), (0, 0, 0))
    r2 = b.add_node("GyroMid", b.add_mesh("Mid", *torus_geo(0.76, 0.03, 48, 12), m_vio), (0, 0, 0))
    r3 = b.add_node("GyroInner", b.add_mesh("Inner", *torus_geo(0.48, 0.026, 40, 10), m_em), (0, 0, 0))
    core = b.add_node("GyroNode", b.add_mesh("Node", *octa_geo(0.18), m_cyan), (0, 0, 0))
    b.add_spin_animation("OuterSpin", r1, (0, 1, 0), duration=6.0, turns=1.0)
    b.add_spin_animation("MidSpin", r2, (1, 0, 0.3), duration=4.5, turns=-1.0)
    b.add_spin_animation("InnerSpin", r3, (0.3, 0, 1), duration=3.5, turns=2.0)
    b.add_bob_animation("CoreBob", core, 0.0, amp=0.06, duration=2.4)
    return b.write(out_dir / "ui-radar-gyro.glb")


def build_ui_status_orb(out_dir: Path) -> int:
    b = GlbBuilder()
    m_em = b.add_material("Orb_Emerald", (0.20, 0.83, 0.60, 1.0), metallic=0.55, roughness=0.12, emissive=(0.16, 0.78, 0.52))
    m_cyan = b.add_material("Orb_Ring", (0.13, 0.83, 0.93, 1.0), metallic=0.7, roughness=0.14, emissive=(0.12, 0.74, 0.88))

    core = b.add_node("StatusCore", b.add_mesh("Core", *octa_geo(0.54), m_em), (0, 0, 0))
    ring = b.add_node("OrbitBand", b.add_mesh("Band", *torus_geo(0.92, 0.028, 48, 12), m_cyan), (0, 0, 0), rotation_xyzw=quat_from_euler(0.4, 0, 0.2))
    b.add_spin_animation("CoreSpin", core, (0, 1, 0), duration=4.0, turns=1.0)
    b.add_spin_animation("BandSpin", ring, (0, 1, 0), duration=6.0, turns=-1.0)
    return b.write(out_dir / "ui-status-orb.glb")


def validate_glb(path: Path) -> None:
    data = path.read_bytes()
    assert len(data) >= 20, f"{path}: truncated header"
    magic, version, total_len = struct.unpack_from("<III", data, 0)
    assert magic == 0x46546C67, f"{path}: bad magic"
    assert version == 2, f"{path}: bad version {version}"
    assert total_len == len(data), f"{path}: length mismatch {total_len} != {len(data)}"
    j_len, j_type = struct.unpack_from("<II", data, 12)
    assert j_type == 0x4E4F534A, f"{path}: first chunk not JSON"
    parsed = json.loads(data[20 : 20 + j_len].decode("utf-8").strip())
    assert parsed["asset"]["version"] == "2.0"
    assert len(parsed["meshes"]) >= 1
    assert len(parsed["animations"]) == 1


def main() -> None:
    out_dir = Path(__file__).resolve().parents[2] / "apps" / "web" / "public" / "models"
    builders = [
        ("gateway-pcb.glb", build_gateway_pcb),
        ("silicon-die.glb", build_silicon_die),
        ("sdr-rf.glb", build_sdr_rf),
        ("ecu-glitch.glb", build_ecu_glitch),
        ("tpm-enclave.glb", build_tpm_enclave),
        ("fido-uefi.glb", build_fido_uefi),
        ("ui-shield-beacon.glb", build_ui_shield_beacon),
        ("ui-radar-gyro.glb", build_ui_radar_gyro),
        ("ui-status-orb.glb", build_ui_status_orb),
    ]
    total = 0
    for name, fn in builders:
        sz = fn(out_dir)
        validate_glb(out_dir / name)
        total += sz
        print(f"OK {name:24s} {sz / 1024:6.1f} KB")
    print(f"Generated & validated {len(builders)} binary glTF 2.0 assets ({total / 1024:.1f} KB total) -> {out_dir}")


if __name__ == "__main__":
    main()
