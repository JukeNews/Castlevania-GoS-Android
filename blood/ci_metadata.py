#!/usr/bin/env python3
"""Private, source-only builder metadata and Blood VM check. No Android build."""
from __future__ import annotations
import argparse, hashlib, json, os, platform, re, shutil, subprocess, tarfile, tempfile
from pathlib import Path, PurePosixPath
from host_metadata import read_metadata
PIN = {
 "version":"0.0.28",
 "url":"https://github.com/anomalyco/blood/releases/download/v0.0.28/blood-0.0.28-linux-x86_64.tar.gz",
 "archive_sha256":"6722f48ec0407017595c0539682077132385607710f1657e3766884a6483365b",
 "archive_size":149681457,
 "compiler_sha256":"988ce52183d0709b86602a9cc49d8a83282b25a636c196c384806868568cba10",
 "version_stdout":"blood 0.0.28 (#de7e0ab5, store vintage #b6a0044a)",
}
def digest(path:Path)->str:
 h=hashlib.sha256()
 with path.open("rb") as f:
  for block in iter(lambda:f.read(1024*1024),b""):h.update(block)
 return h.hexdigest()
def need(ok:bool,message:str):
 if not ok:raise RuntimeError(message)
def extract_compiler(archive:Path,target:Path)->Path:
 need(platform.system()=="Linux" and platform.machine() in ("x86_64","AMD64"),"this lock covers Linux x86_64 only")
 need(archive.stat().st_size==PIN["archive_size"] and digest(archive)==PIN["archive_sha256"],"compiler archive mismatch")
 target.mkdir()
 with tarfile.open(archive,"r:gz") as tar:
  members=tar.getmembers()
  need(0<len(members)<4096 and sum(m.size for m in members)<=1024**3,"toolchain archive limits")
  seen=set()
  for m in members:
   path=PurePosixPath(m.name)
   need(bool(path.parts) and not path.is_absolute() and ".." not in path.parts and "\\" not in m.name,"unsafe toolchain member")
   key=path.as_posix()
   need(key not in seen and (m.isfile() or m.isdir()),"duplicate or special toolchain member")
   seen.add(key)
  tar.extractall(target,members=members,filter="data")
 tool=target/"blood"
 need(tool.is_file() and os.access(tool,os.X_OK) and digest(tool)==PIN["compiler_sha256"],"compiler executable mismatch")
 p=subprocess.run([str(tool),"--version"],capture_output=True,text=True,timeout=20,check=True)
 need(p.stdout.strip()==PIN["version_stdout"],"unexpected Blood version")
 return tool
def run(argv:list[str],cwd:Path,env:dict[str,str])->str:
 p=subprocess.run(argv,cwd=cwd,env=env,text=True,capture_output=True,timeout=180)
 # Do not stream paths or environment data from the command logs.
 if p.returncode:
  raise RuntimeError("Blood command stopped (exit %d); use local logs to investigate"%p.returncode)
 need(not re.search(r"(?im)^\s*(?:error|warning):",p.stdout+p.stderr),"compiler diagnostics")
 return p.stdout+p.stderr

def check(repo:Path,archive:Path,out:Path):
 # Exact original public builder text metadata; read via bounded original parser.
 desktop,android,code=read_metadata(repo)
 need(desktop==android,"desktop/Android builder source versions differ")
 project=repo/"blood"
 names=("LICENSE","README.md","package.blood","main.blood","policy.blood","tests.blood","host_metadata.py","ci_metadata.py")
 need(not project.is_symlink(),"linked project")
 pins={}
 for name in names:
  member=project/name
  need(member.is_file() and not member.is_symlink() and member.stat().st_size<=131072,"missing, linked or oversize source member")
  pins[name]=digest(member)
 original=["installer/gos_setup/__init__.py","android-builder/app/build.gradle.kts"]
 original_pins={name:digest(repo/name) for name in original}
 need(not out.exists(),"receipt destination already exists")
 with tempfile.TemporaryDirectory(prefix="blood-source-metadata-") as tmp:
  w=Path(tmp);here=w/"source";here.mkdir();home=w/"home";home.mkdir();temp=w/"tmp";temp.mkdir()
  for name in names:shutil.copyfile(project/name,here/name)
  lines=(here/"tests.blood").read_text(encoding="utf-8").splitlines()
  assertions=[line.strip() for line in lines if line.lstrip().startswith("assert ")]
  need(len(assertions)==len(set(assertions))==72,"missing or duplicate exact fixture assertion")
  tool=extract_compiler(archive,w/"toolchain")
  env={"PATH":os.defpath,"HOME":str(home),"TMPDIR":str(temp),"BLOOD_OFFLINE":"1","BLOOD_STD_STORE":str(tool.parent/"std-store")}
  need(run([str(tool),"--version"],here,env).strip()==PIN["version_stdout"],"wrong compiler version")
  run([str(tool),"check"],here,env);run([str(tool),"--frozen","check"],here,env)
  vm=run([str(tool),"--frozen","test","--engine","vm"],here,env)
  m=re.search(r"executed=(\d+) passed=(\d+) failed=(\d+) skipped=(\d+) refused=(\d+)",vm)
  need(m and tuple(map(int,m.groups()))==(5,5,0,0,0),"VM gate incomplete")
  need(all(digest(project/name)==pins[name]==digest(here/name) for name in names),"candidate source changed")
  need(all(digest(repo/name)==original_pins[name] for name in original),"original metadata changed")
 result={"scope":"public builder source metadata only, not installation/Android native","desktop_builder":".".join(map(str,desktop)),"android_builder":".".join(map(str,android)),
         "source_builder_code":code,"source_metadata_sha256":original_pins,"candidate_source_sha256":pins,"compiler":PIN,"vm_suites":5,"typed_fixture_assertions":72,"game_material_read":False,"apk_built":False}
 out.parent.mkdir(parents=True,exist_ok=True)
 with out.open("x",encoding="utf-8") as f:f.write(json.dumps(result,sort_keys=True,indent=2)+"\n")
 print(json.dumps({"metadata_only":True,"matching_builder_versions":True,"source_builder_code":code,"vm_suites":5,"assertions":72}))
if __name__=="__main__":
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--repo",type=Path,required=True);p.add_argument("--archive",type=Path,required=True);p.add_argument("--receipt",type=Path,required=True)
 a=p.parse_args();check(a.repo.resolve(),a.archive.resolve(),a.receipt.resolve())
