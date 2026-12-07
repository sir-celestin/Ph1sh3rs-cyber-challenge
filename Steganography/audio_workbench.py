#!/usr/bin/env python3
"""Ask for an audio file and optionally create a spectrogram PNG or WAV via ffmpeg."""
from pathlib import Path
import shutil
import subprocess


def main():
    if not shutil.which('ffmpeg'):
        print('Requires ffmpeg: sudo apt install -y ffmpeg');return
    path=Path(input('Full audio filename/path: ').strip().strip('"')).expanduser()
    if not path.is_file():print('File not found.');return
    print('1) Generate spectrogram PNG\n2) Convert to 16-bit PCM WAV\n3) Read metadata with ffprobe')
    mode=input('Choose [1-3]: ').strip()
    if mode not in ('1','2','3'):print('Invalid choice');return
    if mode=='3':
        cmd=['ffprobe','-hide_banner','-protocol_whitelist','file,pipe','-i',str(path)]
        if not shutil.which('ffprobe'):print('ffprobe not installed');return
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=30)
        print((p.stdout+p.stderr)[:7000]);return
    suggestion=str(path.with_name(path.stem+('_spectrogram.png' if mode=='1' else '_converted.wav')))
    out=Path(input(f'Output file [{suggestion}]: ').strip() or suggestion).expanduser()
    if out.exists():print('Refusing to overwrite existing output.');return
    if out.resolve()==path.resolve():print('Refusing to overwrite source.');return
    if mode=='1':
        cmd=['ffmpeg','-nostdin','-hide_banner','-loglevel','error','-protocol_whitelist','file,pipe','-i',str(path),'-lavfi','showspectrumpic=s=1280x720:legend=1','-frames:v','1','-n',str(out)]
    else:
        cmd=['ffmpeg','-nostdin','-hide_banner','-loglevel','error','-protocol_whitelist','file,pipe','-i',str(path),'-acodec','pcm_s16le','-ar','44100','-n',str(out)]
    try:
        run=subprocess.run(cmd,capture_output=True,text=True,timeout=120)
        print('Created:',out if run.returncode==0 and out.exists() else 'nothing')
        if run.returncode: print(run.stderr[:3000])
    except subprocess.TimeoutExpired:print('Timed out. Check file or size.')

if __name__=='__main__':main()
