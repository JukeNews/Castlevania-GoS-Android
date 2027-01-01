#!/usr/bin/env python3
"""Read only original builder source metadata. Never open a donor or built game."""
import re
from pathlib import Path
MAX=2147483647
def exact(pattern,text):
 matches=re.findall(pattern,text,re.M)
 if len(matches)!=1:raise ValueError("missing or ambiguous source version")
 return matches[0]
def semver(value):
 if not re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)",value):
  raise ValueError("invalid builder version")
 parts=tuple(int(x) for x in value.split("."))
 if any(x>=1<<64 for x in parts):raise ValueError("builder version part outside u64")
 return parts
def source_metadata(init,gradle):
 desktop=semver(exact(r'^__version__[^\S\n]*=[^\S\n]*"([^"\n]+)"[^\S\n]*(?:#.*)?$',init))
 android=semver(exact(r'^\s*versionName[^\S\n]*=[^\S\n]*"([^"\n]+)"[^\S\n]*(?://.*)?$',gradle))
 code=int(exact(r'^\s*versionCode[^\S\n]*=[^\S\n]*(0|[1-9][0-9]*)[^\S\n]*(?://.*)?$',gradle))
 strict_code(code,None)
 return desktop,android,code
def strict_code(base,requested):
 # Host boundary, unlike equality-first original source branch: reject float,
 # bool, string before any unchanged comparison or conversion.
 if type(base) is not int or base<1 or base>MAX:raise ValueError("invalid base")
 if requested is None:return base
 if type(requested) is not int or not base<=requested<=MAX:raise ValueError("invalid requested code")
 return requested
def read_metadata(repo:Path):
 repo=repo.resolve()
 def read(relative):
  p=repo/relative
  current=repo
  for part in Path(relative).parts:
   current=current/part
   if current.is_symlink():raise ValueError("linked source metadata file")
  if not p.is_file() or not p.resolve().is_relative_to(repo) or p.stat().st_size>131072:raise ValueError("invalid source metadata file")
  return p.read_text(encoding="utf-8")
 return source_metadata(read("installer/gos_setup/__init__.py"),read("android-builder/app/build.gradle.kts"))

def main():
 import argparse,json
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument("--repo",required=True,type=Path)
 parser.add_argument("--requested-version-code",type=str)
 args=parser.parse_args()
 try:
  desktop,android,base=read_metadata(args.repo)
 except (OSError,ValueError,RuntimeError):
  # Path.resolve can report a symlink loop as RuntimeError on Python 3.12.
  parser.exit(2,"invalid or unreadable source metadata\n")
 try:
  requested=args.requested_version_code
  if requested is not None and not re.fullmatch(r"[1-9][0-9]*",requested):
   parser.exit(2,"invalid requested code\n")
  code=strict_code(base,int(requested) if requested is not None else None)
 except ValueError:
  parser.exit(2,"invalid requested code\n")
 result={"desktop_builder":".".join(map(str,desktop)),"android_builder":".".join(map(str,android)),"matches":desktop==android,"source_builder_code":base,"requested_source_code":code,"metadata_only":True}
 print(json.dumps(result,sort_keys=True))
 if desktop!=android:raise SystemExit(1)
if __name__=="__main__":main()
