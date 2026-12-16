# LockSonar Brand Guide

Official geometric brand kit for **LockSonar** (`Kadvora_LockSonar`). The emblem pairs a precision security lock core with concentric passive sonar arcs to communicate continuous, read-only vigilance.

## Asset Inventory

| Asset | Dimensions | Format | Usage |
| --- | --- | --- | --- |
| [`docs/assets/locksonar-icon.svg`](assets/locksonar-icon.svg) | `128×128` viewBox | SVG | Primary app icon tile (README, docs, favicons, marketplaces) |
| [`docs/assets/locksonar-mark.svg`](assets/locksonar-mark.svg) | `64×64` viewBox | SVG | Transparent emblem for dark surfaces (`#0F172A` Adminhtml bar) |
| [`docs/assets/locksonar-mark-dark.svg`](assets/locksonar-mark-dark.svg) | `64×64` viewBox | SVG | Transparent emblem for light surfaces (Executive PDF report) |
| [`docs/assets/locksonar-icon-512.png`](assets/locksonar-icon-512.png) | `512×512` px | PNG (RGBA) | GitHub avatar, Packagist, app listings, high-DPI icons |
| [`docs/assets/social-preview.png`](assets/social-preview.png) | `1280×640` px | PNG (RGB) | GitHub repository social preview & Open Graph card |

## Color Tokens

| Token | Hex | Role |
| --- | --- | --- |
| Deep Slate | `#0F172A` | Primary dark canvas, Adminhtml topbar, light-mode lock ink |
| Slate | `#1E293B` | Tile borders, elevated dark panels, slate action buttons |
| Security Sky | `#0284C7` / `#38BDF8` | Outer sonar arc (`#0284C7` light / `#38BDF8` dark), primary accents |
| Security Teal | `#0F766E` / `#14B8A6` | Inner sonar arc & emitter core (`#0F766E` light / `#14B8A6` dark), read-only posture |
| Crisp White | `#F8FAFC` | Lock silhouette on dark surfaces, primary dark-mode typography |

## Usage Rules

- **Minimum size:** Render `locksonar-icon` at `>= 24×24px` and standalone marks at `>= 20×20px`; never embed text inside the icon.
- **Clear space:** Maintain at least `25%` of the mark width as unobstructed padding around all edges.
- **Surface pairing:** Use `locksonar-mark.svg` on dark `#0F172A`/`#1E293B` backgrounds and `locksonar-mark-dark.svg` on `#FFFFFF`/`#F8FAFC` surfaces (including print/PDF).
- **Integrity:** Do not rotate, stretch, recolor outside the palette, or alter stroke proportions.
- **GitHub Social Preview:** Upload `docs/assets/social-preview.png` under **GitHub Repository Settings → General → Social preview → Edit**.
