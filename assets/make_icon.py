# Draws the app icon: one file cut into two halves. Needs Pillow.
from pathlib import Path
from PIL import Image, ImageDraw

here = Path(__file__).parent
s = 1024
img = Image.new("RGBA", (s, s))
d = ImageDraw.Draw(img)
d.rounded_rectangle((0, 0, s - 1, s - 1), 220, fill=(37, 99, 235, 255))
# Top half of the page, with a folded corner
d.polygon([(260, 150), (620, 150), (764, 294), (764, 440), (260, 440)], fill="white")
d.polygon([(620, 150), (620, 294), (764, 294)], fill=(191, 219, 254, 255))
# Bottom half
d.rectangle((260, 584, 764, 874), fill="white")
# Cut line
for x in range(130, 860, 150):
    d.rounded_rectangle((x, 486, x + 90, 538), 26, fill=(250, 204, 21, 255))
img.resize((256, 256), Image.LANCZOS).save(here / "icon.png")
img.save(here / "app.ico", sizes=[(n, n) for n in (16, 24, 32, 48, 64, 128, 256)])
