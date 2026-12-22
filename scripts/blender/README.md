# SentinelForge Blender 4.x Asset Studio

This directory provides:

1. **Authoritative Blender 4.x Python (`bpy`) scripts** — open, inspect, sculpt, or re-bake any hardware twin or custom animated UI element with Principled BSDF materials directly inside Blender:
   - `build_hardware_twins.py` — Generates all 6 PBR hardware twin assemblies (`gateway-pcb`, `silicon-die`, `sdr-rf`, `ecu-glitch`, `tpm-enclave`, `fido-uefi`) with beveled chamfers, metallic/roughness materials, emissive rails, and looping keyframe animations.
   - `build_ui_elements.py` — Generates all 6 custom animated 3D UI elements (`ui-shield-beacon`, `ui-radar-gyro`, `ui-status-orb`, `ui-neural-core`, `ui-lock-vault`, `ui-packet-pulse`).
2. **Headless binary glTF 2.0 (`.glb`) compiler (`generate_glb_assets.py`)** — Uses pure Python + `numpy` + `Pillow` to compile spec-compliant PBR binary `.glb` assets with embedded 256x256 procedural PNG textures (`TEXCOORD_0`), chamfered bevels, and `KHR_materials_clearcoat` directly into `apps/web/public/models/` on machines without Blender installed.

## Re-Baking Directly in Blender 4.x

```powershell
# Install Blender (once)
winget install -e --id BlenderFoundation.Blender

# Build & export all 6 hardware twins (.glb)
blender --background --python scripts/blender/build_hardware_twins.py -- --out apps/web/public/models

# Build & export all 6 custom animated 3D UI elements (.glb)
blender --background --python scripts/blender/build_ui_elements.py -- --out apps/web/public/models
```

## Regenerating via Python + NumPy (No Blender Required)

```powershell
python scripts/blender/generate_glb_assets.py
```

All exported `.glb` assets share identical node naming, metric scale, PBR material conventions (`baseColorFactor`, `metallicFactor`, `roughnessFactor`, `emissiveFactor`), and looping animation clips so `apps/web/app/components/HardwareTwin3DCanvas.tsx` and `apps/web/app/components/BlenderUiElement.tsx` load them seamlessly via Three.js `GLTFLoader`.
