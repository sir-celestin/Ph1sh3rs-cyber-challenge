#!/usr/bin/env python3
"""Interactive two-level launcher for the SANReN CTF toolkit."""
import json,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent

def select(options,desc):
    while True:
        for i,x in enumerate(options,1):print(f'  {i:2}. {desc(x)}')
        print('   0. Back / Quit')
        a=input('Choose a number: ').strip()
        if a in ('0','q','Q','exit'):return None
        if a.isdigit() and 1<=int(a)<=len(options):return options[int(a)-1]
        print('Try a listed number.')

def main():
    data=json.loads((ROOT/'manifest.json').read_text())
    cats=data['categories']
    print('\nSANReN Universal Interactive Toolkit | local-first, permissions-first')
    while True:
        cat=select(cats,lambda x:x['name']+' ('+str(len(x['scripts']))+' Python scripts)')
        if cat is None:return
        print('\n'+cat['note']+'\n')
        options=cat['scripts']
        if not options:print('See',cat['folder']+'/README.md');continue
        while True:
            item=select(options,lambda x:x['file']+'  '+(' [PROMPTS] ' if x['interactive'] else ' [CLI] ')+x['description'][:75])
            if item is None:break
            path=ROOT/cat['folder']/item['file']
            if not item['interactive'] and not item['noargs']:
                print('This one needs command-line arguments; see the category README and its --help:')
                subprocess.run([sys.executable,str(path),'--help'],cwd=str(path.parent),check=False)
                continue
            try:
                subprocess.run([sys.executable,str(path)],cwd=str(ROOT),check=False)
            except KeyboardInterrupt:print('\nStopped; returning to menu.')
            print('\nBack to toolkit menu.\n')
if __name__=='__main__':
    try:main()
    except (KeyboardInterrupt,EOFError):print('\nBye.')
