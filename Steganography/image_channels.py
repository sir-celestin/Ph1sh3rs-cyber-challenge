#!/usr/bin/env python3
"""Export individual RGB channels and basic least-significant-bit visualizations from a local image."""
from pathlib import Path

def main():
    try:from PIL import Image
    except ImportError:
        print('Needs Pillow: sudo apt install -y python3-pil');return
    p=Path(input('Full image path (PNG/BMP recommended): ').strip().strip('"')).expanduser()
    if not p.is_file():print('File not found');return
    out=Path(input('Output directory [image_channels]: ').strip() or 'image_channels').expanduser()
    if out.exists():print('Output directory already exists; use a NEW one to avoid overwrites.');return
    with Image.open(p) as original:
        if original.width*original.height > 35_000_000:print('Image too large for quick mode');return
        image=original.convert('RGB')
        out.mkdir(parents=True)
        for name, ch in zip('RGB',image.split()):
            ch.save(out/f'{name}_grayscale.png')
            for bit in (0,7):
                ch.point(lambda value, bit=bit:255*((value>>bit)&1)).save(out/f'{name}_bit{bit}.png')
    print('Saved individual channels and LSB/MSB visualizations to',out)

if __name__=='__main__':main()
