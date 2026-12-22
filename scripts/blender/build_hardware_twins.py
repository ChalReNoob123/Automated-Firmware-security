"""
Blender 4.x Headless Authoring Script — SentinelForge 3D Hardware Twins.

Usage:
  blender --background --python scripts/blender/build_hardware_twins.py -- --out apps/web/public/models

Produces beveled, Principled-BSDF PBR shaded, keyframe-animated glTF 2.0 (.glb)
assemblies matching the exact asset IDs loaded by HardwareTwin3DCanvas.tsx:
  gateway-pcb.glb, silicon-die.glb, sdr-rf.glb,
  ecu-glitch.glb, tpm-enclave.glb, fido-uefi.glb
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
    scene = bpy.context.scene
    scene.render.fps = 30
    scene.frame_start = 1
    scene.frame_end = 120


def make_pbr_mat(name: str, color: tuple[float, float, float, float], metallic: float, roughness: float, emission=None, emission_strength: float = 0.0):
    mat = bpy.data.materials.new(name=name)
    mat.use_nodes = True
    bsdf = mat.node_tree.nodes.get("Principled BSDF")
    bsdf.inputs["Base Color"].default_value = color
    bsdf.inputs["Metallic"].default_value = metallic
    bsdf.inputs["Roughness"].default_value = roughness
    if emission is not None and "Emission Color" in bsdf.inputs:
        bsdf.inputs["Emission Color"].default_value = (*emission, 1.0)
        bsdf.inputs["Emission Strength"].default_value = emission_strength
    return mat


def add_beveled_box(name: str, size: tuple[float, float, float], loc: tuple[float, float, float], mat, bevel_width: float = 0.025):
    bpy.ops.mesh.primitive_cube_add(size=1.0, location=loc)
    obj = bpy.context.active_object
    obj.name = name
    obj.scale = size
    bpy.ops.object.transform_apply(scale=True)
    mod = obj.modifiers.new("Bevel", "BEVEL")
    mod.width = bevel_width
    mod.segments = 3
    obj.data.materials.append(mat)
    return obj


def add_cylinder(name: str, radius: float, depth: float, loc: tuple[float, float, float], mat, rot=(0.0, 0.0, 0.0), verts: int = 32):
    bpy.ops.mesh.primitive_cylinder_add(vertices=verts, radius=radius, depth=depth, location=loc, rotation=rot)
    obj = bpy.context.active_object
    obj.name = name
    obj.data.materials.append(mat)
    return obj


def add_torus(name: str, major: float, minor: float, loc: tuple[float, float, float], mat, rot=(0.0, 0.0, 0.0)):
    bpy.ops.mesh.primitive_torus_add(major_radius=major, minor_radius=minor, major_segments=64, minor_segments=16, location=loc, rotation=rot)
    obj = bpy.context.active_object
    obj.name = name
    obj.data.materials.append(mat)
    return obj


def animate_spin(obj, axis: int = 2, turns: float = 1.0) -> None:
    obj.rotation_euler[axis] = 0.0
    obj.keyframe_insert(data_path="rotation_euler", frame=1)
    obj.rotation_euler[axis] = math.pi * 2.0 * turns
    obj.keyframe_insert(data_path="rotation_euler", frame=121)
    if obj.animation_data and obj.animation_data.action:
        for fc in obj.animation_data.action.fcurves:
            for kp in fc.keyframe_points:
                kp.interpolation = "LINEAR"


def export_glb(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    bpy.ops.export_scene.gltf(
        filepath=str(path),
        export_format="GLB",
        export_yup=True,
        export_apply=True,
        export_animations=True,
        export_materials="EXPORT",
    )
    print(f"Exported {path}")


def build_gateway_pcb(out_dir: Path) -> None:
    reset_scene()
    pcb_mat = make_pbr_mat("PCB_SolderMask", (0.02, 0.11, 0.18, 1.0), 0.25, 0.36)
    alu_mat = make_pbr_mat("Brushed_Alu", (0.14, 0.19, 0.26, 1.0), 0.92, 0.24)
    gold_mat = make_pbr_mat("ENIG_Gold", (0.86, 0.68, 0.24, 1.0), 0.98, 0.16)
    cyan_mat = make_pbr_mat("Trace_Cyan", (0.13, 0.83, 0.93, 1.0), 0.4, 0.2, emission=(0.13, 0.83, 0.93), emission_strength=3.0)
    violet_mat = make_pbr_mat("Trace_Violet", (0.66, 0.33, 0.97, 1.0), 0.4, 0.2, emission=(0.66, 0.33, 0.97), emission_strength=2.5)
    shield_mat = make_pbr_mat("Shield_Steel", (0.35, 0.42, 0.50, 1.0), 0.95, 0.2)

    add_beveled_box("PCB_Substrate", (3.2, 2.05, 0.12), (0, 0, -0.1), pcb_mat, 0.03)
    for i, y in enumerate((-0.52, -0.18, 0.22, 0.52)):
        add_beveled_box(f"Bus_Rail_{i}", (2.7, 0.038, 0.02), (0, y, -0.03), cyan_mat if i % 2 == 0 else violet_mat, 0.004)
    for i, y in enumerate((-0.55, 0.0, 0.55)):
        add_beveled_box(f"IO_Shield_{i}", (0.38, 0.36, 0.26), (1.38, y, 0.08), shield_mat, 0.02)
    for sx in (-1.42, 1.42):
        for sy in (-0.86, 0.86):
            add_cylinder(f"Standoff_{sx}_{sy}", 0.085, 0.24, (sx, sy, -0.14), gold_mat)
    for idx in range(10):
        col, row = idx % 5, idx // 5
        add_cylinder(f"JTAG_Pin_{idx}", 0.02, 0.26, (-1.1 + (col - 2) * 0.13, -0.55 + (row - 0.5) * 0.14, 0.1), gold_mat, verts=16)

    add_beveled_box("SoC_Package", (0.94, 0.94, 0.12), (0.08, 0.04, 0.05), alu_mat, 0.02)
    for k in range(7):
        add_beveled_box(f"Heatsink_Fin_{k}", (0.86, 0.045, 0.22), (0.08, -0.3 + k * 0.11, 0.22), alu_mat, 0.008)

    bpy.ops.object.empty_add(type="PLAIN_AXES", location=(0.08, 0.04, 0.38))
    hub = bpy.context.active_object
    hub.name = "Fan_Rotor"
    for b in range(5):
        ang = (b / 5.0) * math.pi * 2
        blade = add_beveled_box(f"Fan_Blade_{b}", (0.34, 0.09, 0.025), (math.cos(ang) * 0.2, math.sin(ang) * 0.2, 0.0), cyan_mat, 0.005)
        blade.rotation_euler = (0.35, 0.0, ang)
        blade.parent = hub
    animate_spin(hub, axis=2, turns=2.0)

    ring = add_torus("Telemetry_Halo", 2.05, 0.018, (0, 0, -0.32), cyan_mat)
    animate_spin(ring, axis=2, turns=1.0)
    export_glb(out_dir / "gateway-pcb.glb")


def build_silicon_die(out_dir: Path) -> None:
    reset_scene()
    substrate = make_pbr_mat("Ceramic_Substrate", (0.06, 0.1, 0.16, 1.0), 0.35, 0.38)
    silicon = make_pbr_mat("Silicon_Wafer", (0.18, 0.26, 0.38, 1.0), 0.96, 0.12)
    gold = make_pbr_mat("Bond_Gold", (0.92, 0.72, 0.24, 1.0), 0.99, 0.14)
    glow = make_pbr_mat("Die_Glow", (0.22, 0.85, 0.98, 1.0), 0.4, 0.15, emission=(0.22, 0.85, 0.98), emission_strength=3.5)

    add_beveled_box("Carrier_Substrate", (2.6, 2.6, 0.16), (0, 0, -0.18), substrate, 0.04)
    add_beveled_box("Die_Core", (1.35, 1.35, 0.14), (0, 0, 0.06), silicon, 0.02)
    add_beveled_box("Die_Logic_Glow", (0.85, 0.85, 0.04), (0, 0, 0.15), glow, 0.01)
    for i in range(-4, 5):
        for j in range(-4, 5):
            if abs(i) == 4 or abs(j) == 4:
                add_cylinder(f"BGA_{i}_{j}", 0.055, 0.09, (i * 0.24, j * 0.24, -0.3), gold, verts=12)
    for i in range(6):
        off = -0.5 + i * 0.2
        add_cylinder(f"Wire_X_{i}", 0.012, 0.56, (off, 0.82, 0.04), gold, rot=(1.35, 0, 0), verts=8)
        add_cylinder(f"Wire_Xn_{i}", 0.012, 0.56, (off, -0.82, 0.04), gold, rot=(-1.35, 0, 0), verts=8)
    halo = add_torus("Faraday_Ring", 1.78, 0.024, (0, 0, 0.28), glow)
    animate_spin(halo, axis=2, turns=1.0)
    export_glb(out_dir / "silicon-die.glb")


def build_remaining_twins(out_dir: Path) -> None:
    for name in ("sdr-rf", "ecu-glitch", "tpm-enclave", "fido-uefi"):
        reset_scene()
        body = make_pbr_mat("Chassis_Anodized", (0.09, 0.12, 0.19, 1.0), 0.9, 0.24)
        gold = make_pbr_mat("Connector_Gold", (0.9, 0.7, 0.22, 1.0), 0.98, 0.16)
        em = (0.66, 0.33, 0.97) if name == "sdr-rf" else (0.96, 0.62, 0.04) if name == "ecu-glitch" else (0.2, 0.83, 0.6)
        accent = make_pbr_mat("Accent_Glow", (*em, 1.0), 0.4, 0.18, emission=em, emission_strength=3.0)
        add_beveled_box(f"{name}_Chassis", (2.4, 1.6, 0.42), (0, 0, -0.05), body, 0.05)
        add_beveled_box(f"{name}_Module", (1.1, 0.9, 0.24), (0, 0, 0.26), accent if name == "tpm-enclave" else body, 0.03)
        add_cylinder(f"{name}_Port_L", 0.08, 0.35, (-0.75, 0.95, 0.02), gold, rot=(math.pi / 2, 0, 0))
        add_cylinder(f"{name}_Port_R", 0.08, 0.35, (0.75, 0.95, 0.02), gold, rot=(math.pi / 2, 0, 0))
        ring = add_torus(f"{name}_Halo", 1.75, 0.022, (0, 0, 0.38), accent)
        animate_spin(ring, axis=2, turns=1.0)
        export_glb(out_dir / f"{name}.glb")


if __name__ == "__main__":
    target = parse_out_dir()
    build_gateway_pcb(target)
    build_silicon_die(target)
    build_remaining_twins(target)
