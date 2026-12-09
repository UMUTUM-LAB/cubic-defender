"""Construit crates/cubic-ui/icons/icon.ico à partir de icon.png (512 px)."""
from PIL import Image
im = Image.open("crates/cubic-ui/icons/icon.png").convert("RGBA")
im.save("crates/cubic-ui/icons/icon.ico", sizes=[(s, s) for s in (16, 24, 32, 48, 64, 128, 256)])
