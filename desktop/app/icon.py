"""Draw the app icon at every size macOS asks for."""

import sys
from pathlib import Path

from PIL import Image, ImageDraw

SIZE = 1024
SCALE = 2  # drawn larger and shrunk, for smooth edges
TOP, BOTTOM = (58, 141, 224), (9, 58, 120)


def box(*values: float) -> tuple[float, ...]:
    return tuple(v * SCALE for v in values)


shade = Image.new("RGBA", (1, SIZE * SCALE))
for y in range(SIZE * SCALE):
    t = min(max((y / SCALE - 100) / 824, 0), 1)
    shade.putpixel(
        (0, y), (*(round(a + (b - a) * t) for a, b in zip(TOP, BOTTOM, strict=True)), 255)
    )
mask = Image.new("L", (SIZE * SCALE, SIZE * SCALE), 0)
ImageDraw.Draw(mask).rounded_rectangle(box(100, 100, 924, 924), 185 * SCALE, fill=255)
image = Image.new("RGBA", mask.size, (0, 0, 0, 0))
image.paste(shade.resize(mask.size), (0, 0), mask)
draw = ImageDraw.Draw(image)


def curve(a: tuple, b: tuple, c: tuple, d: tuple) -> list[tuple[float, float]]:
    """Points along a cubic Bezier curve."""
    points = []
    for step in range(61):
        t, u = step / 60, 1 - step / 60
        points.append(tuple(
            (u**3 * p + 3 * u * u * t * q + 3 * u * t * t * r + t**3 * s) * SCALE
            for p, q, r, s in zip(a, b, c, d, strict=True)
        ))  # fmt: skip
    return points


half = curve((512, 218), (590, 282), (680, 304), (762, 306)) + curve(
    (762, 306), (780, 560), (700, 730), (512, 818)
)
mirrored = [(SIZE * SCALE - x, y) for x, y in reversed(half)]
draw.polygon(half + mirrored, fill="white")
# Inside the shield: a project's tiles, one of them the problem.
for row in range(2):
    for column in range(2):
        x, y = 398 + column * 124, 392 + row * 124
        color = "#e5382f" if (row, column) == (0, 1) else "#1f63ad"
        draw.rounded_rectangle(box(x, y, x + 104, y + 104), 22 * SCALE, fill=color)
image = image.resize((SIZE, SIZE), Image.LANCZOS)
folder = Path(sys.argv[1])
folder.mkdir(parents=True, exist_ok=True)
for size in (16, 32, 128, 256, 512):
    image.resize((size, size), Image.LANCZOS).save(folder / f"icon_{size}x{size}.png")
    image.resize((size * 2, size * 2), Image.LANCZOS).save(folder / f"icon_{size}x{size}@2x.png")
