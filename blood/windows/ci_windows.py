#!/usr/bin/env python3
"""Pinned no-install Blood Windows x64 gate. Static mode is NOT native QA."""
from __future__ import annotations
import argparse, ctypes, hashlib, json, os, re, shutil, struct, subprocess, sys, tempfile
from pathlib import Path
from stage_archive import PINS, stage, sha_file
from pe_probe import X64, inspect, query_process, classify, inprocess_pair
from win_observe import run_observed

VERSION="0.0.28"
TARGET="windows-x64"
SOURCE_PINS={'LICENSE': '78fefd8c43863fbf2f9e37f40c163fe71b9c03beea7d7868e9b54700f6e1a3e4', 'README.md': '630980616b865f86bfce33d13ba018cb6b1e80e25e59ecbcc283a99b22df2f06', 'ci_metadata.py': '40cee1f60b98e27d29da6f6edf888ac1e62f89594048c3d318854090453e62d0', 'host_metadata.py': 'd91d5b56748acf3e3e41232dc22818724fb6638f4b0c7445e654fd1b8d577c32', 'main.blood': '79d6119d888aa16cd60ad1432a5dcf49419514e9636b82a4453d81f485a1ee34', 'package.blood': '655da382e0b3aeb3734326cfd1e96e3f7955c8307eb8652960996be2299b13da', 'policy.blood': 'b4eac4a5991d5f7c0beaf8959ad5eea824299cb7c5f9fa88366e3458b0201fa4', 'tests.blood': '8069af702ac1127c9a77ac29cdf4e518527484327e2ce520b767a44d4529c98c'}
METADATA_PINS={'installer/gos_setup/__init__.py': 'a72befe6b35f5d005c7db50a7cf95da18be943b90b1290ac22413cc5e21848ab', 'android-builder/app/build.gradle.kts': 'a4af5e757629a6b09499515640b077646d36c78875284375f428ce50e603dec8'}
LIBS=("kernel32.lib","synchronization.lib","bcrypt.lib","ws2_32.lib","legacy_stdio_definitions.lib","msvcrt.lib","ucrt.lib","vcruntime.lib")

def need(value,message):
 if not value:raise RuntimeError(message)
def native_x64():
 need(os.name=="nt" and struct.calcsize("P")==8,"actual native Windows x64 runner required; no emulation")
 p=query_process()
 need(p["host_machine"]==X64 and p["reported_process_machine"]==0,"real Windows native x64 process required")
 caller=inspect(p["image_path"])
 classify(p["host_machine"],p["reported_process_machine"],caller,expected_machine=X64,expected_role="exe")
 return {"host_machine":p["host_machine"],"process_machine":p["reported_process_machine"],"caller":caller}
def run(args,work,env,timeout=180):
 p=subprocess.run([str(x) for x in args],cwd=work,env=env,capture_output=True,text=True,errors="replace",timeout=timeout)
 if p.returncode:
  msg=(p.stdout+p.stderr).replace(str(work),"<source>")
  for key in ("TEMP","TMP","LOCALAPPDATA","USERPROFILE","BLOOD_STD_STORE"):
   if env.get(key):msg=msg.replace(env[key],"<isolated>")
  lines=[s for s in msg.splitlines() if re.search(r"(error:|failed|refused|missing|not supported)",s,re.I)]
  raise RuntimeError("isolated command failed (exit %d): %s"%(p.returncode," | ".join(lines[-5:])[:1600]))
 return p.stdout+p.stderr
def observed(exe,args,work,env,timeout=180):
 proof,out,err=run_observed(exe,args,work,env,X64,X64,timeout)
 need(proof["rc"]==0 and proof["actual_image_matches"] and proof["process_executed"] and proof["architecture"]["route"]=="windows-x64-native-host","observed actual child execution failed or was not native x64")
 need(not err,"unexpected native child stderr")
 decoded=out.decode("utf-8",errors="strict")
 normalized=decoded.removesuffix("\r\n") if decoded.endswith("\r\n") else decoded.removesuffix("\n")
 return normalized,proof
def isolated_sdk_env(env):
 # Only Windows toolchain environment names; discard runner credentials and
 # unrelated app, proxy, network, package-manager and CI variables.
 names={"PATH","LIB","LIBPATH","INCLUDE","COMSPEC","SYSTEMROOT","WINDIR","SYSTEMDRIVE","PATHEXT",
        "PROGRAMFILES","PROGRAMFILES(X86)","PROGRAMW6432","PROCESSOR_ARCHITECTURE","NUMBER_OF_PROCESSORS",
        "OS","LOCALE","USERPROFILE","HOMEDRIVE","HOMEPATH","HOME","APPDATA","LOCALAPPDATA","TEMP","TMP",
        "WINDOWSLIBPATH","PLATFORM","PREFERREDTOOLARCHITECTURE"}
 prefixes=("WINDOWSSDK","UCRT","UNIVERSALCRT","VCTOOLS","VCINSTALL","VSCMD_","VSINSTALL","VISUALSTUDIO",
           "EXTENSIONSDK","NETFXSDK","FRAMEWORK")
 return {k.upper():v for k,v in env.items() if k.upper() in names or k.upper().startswith(prefixes)}
def msvc_environment(work):
 # The actual Windows runner, not an assumed environment variable, selects
 # installed x64 MSVC desktop workload and SDK. No install or global PATH edit.
 vswhere=Path(os.environ.get("ProgramFiles(x86)",r"C:\Program Files (x86)"))/"Microsoft Visual Studio/Installer/vswhere.exe"
 need(vswhere.is_file(),"Visual Studio Installer vswhere unavailable")
 p=subprocess.run([str(vswhere),"-latest","-products","*","-requires","Microsoft.VisualStudio.Component.VC.Tools.x86.x64","-property","installationPath"],capture_output=True,text=True,check=True,timeout=20)
 root=p.stdout.strip()
 need(bool(root) and "\n" not in root,"x64 C++ workload not uniquely found")
 dev=Path(root)/"Common7/Tools/VsDevCmd.bat"
 need(dev.is_file(),"VsDevCmd not found")
 cmd=Path(os.environ.get("SystemRoot",r"C:\Windows"))/"System32/cmd.exe"
 need(cmd.is_file(),"Windows command interpreter missing")
 # Pass a literal Windows command line, not C-runtime argv quoting: cmd parses
 # the contents after /c itself, including the quoted space-bearing batch path.
 command=f'"{cmd}" /d /u /c call "{dev}" -arch=x64 -host_arch=x64 >nul && set'
 p=subprocess.run(command,executable=str(cmd),cwd=work,capture_output=True,timeout=60,check=True)
 env={}
 for line in p.stdout.decode("utf-16-le").splitlines():
  k,sep,v=line.partition("=")
  if sep and k:env[k.upper()]=v
 env=isolated_sdk_env(env)
 need(env.get("VSCMD_ARG_TGT_ARCH","").lower()=="x64","MSVC target is not x64")
 path=env.get("PATH","")
 cc=shutil.which("clang.exe",path=path)
 lld=shutil.which("lld-link.exe",path=path)
 need(cc and lld,"Clang and lld-link required (official Windows guide)")
 version=run([cc,"--version"],work,env).splitlines()[0]
 major=re.search(r"clang version\s+(\d+)",version,re.I)
 need(major and int(major[1])>=16,"Clang 16+ required")
 dirs=[Path(x) for x in env.get("LIB","").split(os.pathsep) if x]
 missing=[name for name in LIBS if not any((d/name).is_file() for d in dirs)]
 need(not missing,"missing Windows SDK/UCRT link libraries: "+", ".join(missing))
 env["BLOOD_CC"]=cc
 return env,version
def source_copy(project,d):
 need(not project.is_symlink(),"linked project root")
 d.mkdir()
 for name,pin in SOURCE_PINS.items():
  p=project/name
  need(p.is_file() and not p.is_symlink() and p.stat().st_size<=131072 and sha_file(p)==pin,"metadata source identity mismatch: "+name)
  shutil.copyfile(p,d/name)
 repo=project.parent
 for name,pin in METADATA_PINS.items():
  member=repo/name
  need(member.is_file() and not member.is_symlink() and sha_file(member)==pin,"builder metadata identity mismatch: "+name)
 # Same user-facing desktop check and one refusal, performed using CLI rather than importing.
 probe=[sys.executable,"-B",str(project/"host_metadata.py"),"--repo",str(repo)]
 for opt,want in [([],120),(["--requested-version-code","121"],121)]:
  result=subprocess.run(probe+opt,capture_output=True,check=True,timeout=20)
  obj=json.loads(result.stdout)
  need(obj==dict(desktop_builder="1.1.10",android_builder="1.1.10",matches=True,source_builder_code=120,requested_source_code=want,metadata_only=True),"host report differs")
 bad=subprocess.run(probe+["--requested-version-code","119"],capture_output=True,timeout=20)
 need(bad.returncode!=0 and not bad.stdout,"unexpected accepted downgrade")
 return "builder_source_id",5,72,dict(SOURCE_PINS)
def vectors():
 # Independent oracle; deliberately do not read expected results out of Blood's tests.
 ints=[-2**63,-1,0,1,119,120,121,2147483646,2147483647,2147483648,2**63-1]
 c=[]
 for base in [-1,0,1,120,2147483647,2147483648]:
  for req in ints:
   want=-1 if not (1<=base<=req<=2147483647) else int(req!=base)
   c.append(("builder_source_version_status_v1",(base,req),want,ctypes.c_int32))
 for args in [(1,1,10,1,1,10),(1,1,10,1,1,9),(1,1,10,1,2,10),(1,1,10,2,1,10),(0,0,0,0,0,0),(1,1,2**64-1,1,1,2**64-1)]:
  c.append(("builder_source_semver_matches_v1",args,int(args[:3]==args[3:]),ctypes.c_uint64))
 return c
def parse_vectors(d,kind,expected):
 c=vectors()
 need(kind=="builder_source_id" and expected==72 and len(c)==len(set((s,a) for s,a,_,_ in c))==72,"fixture cardinality mismatch")
 need(sha_file(d/"tests.blood")==SOURCE_PINS["tests.blood"],"fixture bytes changed")
 return c
def dll_worker(d,kind,expected):
 host=native_x64(); pe=inspect(d/"component.dll")
 abi=inprocess_pair(host["host_machine"],host["process_machine"],host["caller"],pe)
 need(abi["route"]=="windows-x64-native-host","emulated DLL route is outside this gate")
 lib=ctypes.CDLL(str((d/"component.dll").resolve()))
 lib.blood_thread_enter.argtypes=[];lib.blood_thread_enter.restype=ctypes.c_int32
 lib.blood_thread_leave.argtypes=[];lib.blood_thread_leave.restype=None
 lib.blood_last_trap_code.argtypes=[];lib.blood_last_trap_code.restype=ctypes.c_int32
 calls=parse_vectors(d,kind,expected)
 need(lib.blood_thread_enter()==0,"Blood thread entry refused")
 try:
  for symbol,args,want,restype in calls:
   fn=getattr(lib,symbol);fn.argtypes=([ctypes.c_int64]*2 if symbol=="builder_source_version_status_v1" else [ctypes.c_uint64]*6);fn.restype=restype
   got=fn(*args)
   need(lib.blood_last_trap_code()==0 and got==want,"actual DLL mismatch or trap")
 finally:lib.blood_thread_leave()
 print(json.dumps({"native_dll_cases":len(calls),"trap_checked_every_call":True,"actual_caller_dll_abi":abi["route"],"caller_sha256":abi["caller_sha256"],"dll_sha256":abi["dll_sha256"]},sort_keys=True))
def one(project,toolroot,work,native):
 d=work/(project.parent.name.replace(" ","_")+"-source")
 kind,suites,count,pins=source_copy(project,d)
 # Static mode also parses all exact vectors; this is only source/architecture prep.
 parse_vectors(d,kind,count)
 result={"component":kind,"source_sha256":pins,"expected_vm_suites":suites,"expected_native_cases":count,
         "windows_native_verified":False,"windows_program_executed":False}
 if not native:return result
 host=native_x64()
 env,clang=msvc_environment(work)
 runtime=work/"runtime-state"
 runtime.mkdir()
 for sub in ("home","app","cache","tmp"):
  (runtime/sub).mkdir()
 env.update({"HOME":str(runtime/"home"),"USERPROFILE":str(runtime/"home"),"LOCALAPPDATA":str(runtime/"app"),"APPDATA":str(runtime/"app"),
             "TEMP":str(runtime/"tmp"),"TMP":str(runtime/"tmp"),"BLOOD_CACHE_DIR":str(runtime/"cache"),
             "BLOOD_HOME":str(runtime/"home"),"BLOOD_OFFLINE":"1","BLOOD_CPU":"x86-64",
             "BLOOD_STD_STORE":str(toolroot/"share/blood/std-store")})
 for key in ("HOME","USERPROFILE","LOCALAPPDATA","APPDATA","TEMP","TMP","BLOOD_CACHE_DIR","BLOOD_HOME"):
  need(not Path(env[key]).resolve().is_relative_to(d.resolve()),"runtime state overlaps the component checkout")
 tool=toolroot/"bin/blood.exe"
 version,compiler_observation=observed(tool,["--version"],d,env)
 need(re.fullmatch(r"blood 0\.0\.28 \((?:#[0-9a-f]+, )?store vintage #[0-9a-f]{8,64}\)",version),"unexpected native Blood banner")
 run([tool,"check"],d,env);run([tool,"--frozen","check"],d,env)
 vm=run([tool,"--frozen","test","--engine","vm"],d,env)
 ok=re.search(r"executed=(\d+) passed=(\d+) failed=(\d+) skipped=(\d+) refused=(\d+)",vm)
 need(ok and tuple(map(int,ok.groups()))==(suites,suites,0,0,0),"VM did not run every required suite")
 exe=d/"component-smoke.exe";dll=d/"component.dll";header=d/"component.h"
 run([tool,"--frozen","build","--target",TARGET,"--emit","exe","-o",exe],d,env,timeout=300)
 exe_pe=inspect(exe)
 classify(host["host_machine"],host["process_machine"],exe_pe,expected_machine=X64,expected_role="exe")
 smoke,exe_observation=observed(exe,[],d,env)
 need(smoke=="Source metadata preflight only.","real native executable output mismatch")
 run([tool,"--frozen","build","--target",TARGET,"--emit","cdylib","-o",dll,"--emit-header",header],d,env,timeout=300)
 dll_pe=inspect(dll)
 abi=inprocess_pair(host["host_machine"],host["process_machine"],host["caller"],dll_pe)
 need(abi["route"]=="windows-x64-native-host","caller/DLL architecture mismatch")
 header_text=header.read_text(encoding="utf-8")
 for symbol,_,_,_ in parse_vectors(d,kind,count):
  need(re.search(r"\b"+re.escape(symbol)+r"\s*\(",header_text),"generated API header is incomplete")
 # Fresh Python subprocess owns the DLL handle, exits before temp cleanup.
 worker=run([sys.executable,"-B",Path(__file__).resolve(),"--dll-worker",d,kind,str(count)],d,env)
 proof=json.loads(worker)
 need(proof["native_dll_cases"]==count and proof["trap_checked_every_call"] and proof["dll_sha256"]==dll_pe["sha256"],"incomplete actual native DLL proof")
 need(all(sha_file(d/n)==v and sha_file(project/n)==v for n,v in pins.items()),"source bytes changed")
 result.update({"windows_native_verified":True,"windows_program_executed":True,"blood_banner":version,"clang_banner":clang,
                "actual_host_machine":host["host_machine"],"actual_process_machine":host["process_machine"],"source_builder_metadata_sha256":METADATA_PINS,
                "vm_suites_passed":suites,"compiler_observation":compiler_observation,"exe_observation":exe_observation,
                "exe_pe":exe_pe,"exe_stdout":smoke,"dll_pe":dll_pe,"ffi_header_sha256":sha_file(header),
                "dll_proof":proof})
 return result
def main():
 if len(sys.argv)>1 and sys.argv[1]=="--dll-worker":
  need(len(sys.argv)==5,"invalid internal DLL worker args")
  dll_worker(Path(sys.argv[2]),sys.argv[3],int(sys.argv[4]));return
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--archive",type=Path,required=True)
 p.add_argument("--project",type=Path,action="append",required=True)
 p.add_argument("--receipt",type=Path,required=True)
 mode=p.add_mutually_exclusive_group(required=True)
 mode.add_argument("--inspect-only",action="store_true")
 mode.add_argument("--native",action="store_true")
 args=p.parse_args()
 if args.native:native_x64() # fail before staging any PE on a non-Windows host
 need(not args.receipt.exists(),"receipt exists")
 with tempfile.TemporaryDirectory(prefix="blood-win-gate-") as temp:
  w=Path(temp);r=stage(args.archive.resolve(),w/"toolchain",VERSION)
  results=[]
  for i,project in enumerate(args.project):
   need(not project.is_symlink(),"linked project root")
   job=w/f"job{i}";job.mkdir()
   results.append(one(project.resolve(),w/"toolchain",job,args.native))
  receipt={"target":TARGET,"compiler":{"version":VERSION,"archive_sha256":sha_file(args.archive.resolve())},"mode":"native-windows-x64" if args.native else "static-inspection-only",
           "projects":results,"native_windows_verified":bool(args.native and all(x["windows_native_verified"] for x in results)),
           "native_arm64_or_android_qualified":False,"binaries_redistributed":False}
  args.receipt.parent.mkdir(parents=True,exist_ok=True)
  with args.receipt.open("x",encoding="utf-8") as f:f.write(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
 print(json.dumps({"mode":receipt["mode"],"components":[x["component"] for x in results],"native_windows_verified":receipt["native_windows_verified"]}))
if __name__=="__main__":main()
