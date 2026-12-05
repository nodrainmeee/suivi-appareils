"""Génère assets/icon.ico (logo Pulse). Nécessite Pillow."""
from PIL import Image, ImageDraw
S = 256
bg = Image.new("RGB", (S, S))
px = bg.load()
for y in range(S):
    for x in range(S):
        t = (x + y) / (2 * S)
        px[x, y] = (int(79 + 59 * t), int(140 - 48 * t), 255)
mask = Image.new("L", (S, S), 0)
ImageDraw.Draw(mask).rounded_rectangle((0, 0, S - 1, S - 1), 60, fill=255)
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
img.paste(bg, (0, 0), mask)
d = ImageDraw.Draw(img)
d.rounded_rectangle((84, 56, 120, 200), 6, fill="white")
d.ellipse((84, 56, 196, 168), fill="white")
inner = bg.crop((120, 88, 164, 136))
m2 = Image.new("L", inner.size, 0)
ImageDraw.Draw(m2).ellipse((0, 0, 43, 47), fill=255)
img.paste(inner, (120, 88), m2)
d.line([(60, 224), (96, 206), (128, 224), (160, 206), (196, 224)], fill=(255, 255, 255, 180), width=9, joint="curve")
img.save("assets/icon.ico", sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)])
