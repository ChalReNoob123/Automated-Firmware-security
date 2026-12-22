"""
Blender 4.x Headless Authoring Script — SentinelForge Custom Animated 3D UI Elements.

Usage:
  blender --background --python scripts/blender/build_ui_elements.py -- --out apps/web/public/models

Exports:
  ui-shield-beacon.glb, ui-radar-gyro.glb, ui-status-orb.glb,
  ui-neural-core.glb, ui-lock-vault.glb, ui-packet-pulse.glb
"""

from __future__ import annotations

import math
import sys
from pathlib import Path

try:
    import bpy  # type: ignore
except ImportError as exc:
    raise SystemExit(
        "This script requires Blender 4.x (bpy). Install Blender with:\n"
        "  winget install -e --id BlenderFoundation.Blender\n"
        "Or run scripts/blender/generate_glb_assets.py for headless Python compilation."
    ) from exc


def parse_out_dir() -> Path:
    if "--" in sys.argv:
        args = sys.argv[sys.argv.index("--") + 1 :]
        for i, a in enumerate(args):
            if a == "--out" and i + 1 < len(args):
                return Path(args[i + 1]).resolve()
    return Path(__file__).resolve().parents[2] / "apps" / "web" / "public" / "models"


def reset_scene() -> None:
    bpy.ops.wm.read_factory_settings(use_empty=True)
    bpy.context.scene.frame_start = 1
    bpy.context.scene.frame_end = 120


def pbr(name: str, rgba, metallic: float, roughness: float, emission=None, strength: float = 0.0):
    m = bpy.data.materials.new(name=name)
    m.use_nodes = True
    bsdf = m.node_tree.nodes.get("Principled BSDF")
    bsdf.inputs["Base Color"].default_value = rgba
    bsdf.inputs["Metallic"].default_value = metallic
    bsdf.inputs["Roughness"].default_value = roughness
    if emission and "Emission Color" in bsdf.inputs:
        bsdf.inputs["Emission Color"].default_value = (*emission, 1.0)
        bsdf.inputs["Emission Strength"].default_value = strength
    return m


def spin(obj, axis: int = 2, turns: float = 1.0) -> None:
    obj.rotation_euler[axis] = 0.0
    obj.keyframe_insert(data_path="rotation_euler", frame=1)
    obj.rotation_euler[axis] = math.pi * 2.0 * turns
    obj.keyframe_insert(data_path="rotation_euler", frame=121)


def export_glb(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    bpy.ops.export_scene.gltf(filepath=str(path), export_format="GLB", export_yup=True, export_apply=True, export_animations=True)
    print(f"Exported {path}")


def build_all(out_dir: Path) -> None:
    # 1. Shield Beacon
    reset_scene()
    cyan = pbr("UI_Cyan", (0.13, 0.83, 0.93, 1.0), 0.7, 0.16, (0.13, 0.83, 0.93), 3.0)
    slate = pbr("UI_Slate", (0.08, 0.13, 0.22, 1.0), 0.9, 0.22)
    bpy.ops.mesh.primitive_cylinder_add(vertices=6, radius=0.82, depth=0.14)
    hex_frame = bpy.context.active_object
    hex_frame.data.materials.append(slate)
    spin(hex_frame, 2, 1.0)
    bpy.ops.mesh.primitive_torus_add(major_radius=1.08, minor_radius=0.04, major_segments=48, minor_segments=12)
    ring = bpy.context.active_object
    ring.data.materials.append(cyan)
    spin(ring, 0, -1.0)
    export_glb(out_dir / "ui-shield-beacon.glb")

    # 2. Radar Gyro
    reset_scene()
    violet = pbr("UI_Violet", (0.66, 0.33, 0.97, 1.0), 0.65, 0.18, (0.66, 0.33, 0.97), 2.8)
    cyan = pbr("UI_Cyan_Gyro", (0.13, 0.83, 0.93, 1.0), 0.75, 0.15, (0.13, 0.83, 0.93), 3.0)
    bpy.ops.mesh.primitive_torus_add(major_radius=1.05, minor_radius=0.036, major_segments=48, minor_segments=12)
    r1 = bpy.context.active_object
    r1.data.materials.append(cyan)
    spin(r1, 1, 1.0)
    bpy.ops.mesh.primitive_torus_add(major_radius=0.78, minor_radius=0.032, major_segments=48, minor_segments=12)
    r2 = bpy.context.active_object
    r2.data.materials.append(violet)
    spin(r2, 0, -2.0)
    export_glb(out_dir / "ui-radar-gyro.glb")

    # 3. Status Orb
    reset_scene()
    emerald = pbr("UI_Emerald", (0.2, 0.83, 0.6, 1.0), 0.6, 0.14, (0.2, 0.83, 0.6), 3.4)
    bpy.ops.mesh.primitive_ico_sphere_add(subdivisions=1, radius=0.58)
    core = bpy.context.active_object
    core.data.materials.append(emerald)
    spin(core, 2, 1.0)
    export_glb(out_dir / "ui-status-orb.glb")

    # 4. Neural Core (ML & Copilot)
    reset_scene()
    violet = pbr("UI_Neural", (0.68, 0.35, 0.98, 1.0), 0.65, 0.14, (0.56, 0.24, 0.88), 3.2)
    bpy.ops.mesh.primitive_ico_sphere_add(subdivisions=1, radius=0.48)
    nc = bpy.context.active_object
    nc.data.materials.append(violet)
    spin(nc, 2, 1.0)
    export_glb(out_dir / "ui-neural-core.glb")

    # 5. Lock Vault (Anti-RE & Key Vault)
    reset_scene()
    gold = pbr("UI_Gold", (0.95, 0.74, 0.22, 1.0), 0.98, 0.12)
    bpy.ops.mesh.primitive_cube_add(size=0.76)
    lv = bpy.context.active_object
    lv.data.materials.append(gold)
    spin(lv, 2, 1.0)
    export_glb(out_dir / "ui-lock-vault.glb")

    # 6. Packet Pulse (SIEM & Attack Sim)
    reset_scene()
    rose = pbr("UI_Rose", (0.96, 0.25, 0.37, 1.0), 0.55, 0.14, (0.9, 0.18, 0.28), 3.4)
    bpy.ops.mesh.primitive_torus_add(major_radius=1.08, minor_radius=0.032, major_segments=48, minor_segments=12)
    pp = bpy.context.active_object
    pp.data.materials.append(rose)
    spin(pp, 1, 1.0)
    export_glb(out_dir / "ui-packet-pulse.glb")


if __name__ == "__main__":
    build_all(parse_out_dir())
