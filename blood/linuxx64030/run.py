"""Native Linux x86_64 builder source metadata only; no APK or game work."""
import ctypes,hashlib,json,os,platform,re,shutil,struct,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
from census_x64 import census,native_header
PINS={
 "blood/main.blood": "79d6119d888aa16cd60ad1432a5dcf49419514e9636b82a4453d81f485a1ee34",
 "blood/package.blood": "655da382e0b3aeb3734326cfd1e96e3f7955c8307eb8652960996be2299b13da",
 "blood/policy.blood": "b4eac4a5991d5f7c0beaf8959ad5eea824299cb7c5f9fa88366e3458b0201fa4",
 "blood/tests.blood": "8069af702ac1127c9a77ac29cdf4e518527484327e2ce520b767a44d4529c98c",
 "blood/host_metadata.py": "d91d5b56748acf3e3e41232dc22818724fb6638f4b0c7445e654fd1b8d577c32",
 "LICENSE": "78fefd8c43863fbf2f9e37f40c163fe71b9c03beea7d7868e9b54700f6e1a3e4",
 "blood/LICENSE": "78fefd8c43863fbf2f9e37f40c163fe71b9c03beea7d7868e9b54700f6e1a3e4",
 "installer/gos_setup/__init__.py": "a72befe6b35f5d005c7db50a7cf95da18be943b90b1290ac22413cc5e21848ab",
 "android-builder/app/build.gradle.kts": "a4af5e757629a6b09499515640b077646d36c78875284375f428ce50e603dec8",
 "blood/linuxx64030/census_x64.py": "eac18d0f371f056b3527a50dbaa3baa5c2970d721563c855baf8035536e7480c",
 "blood/linuxx64030/linux-profile.json": "5ea738d537bf912708c16ca3cb4d9a34e9c552765e3290456a646b22e790e5c9",
 "blood/linuxx64030/metadata_consumer.c": "98a710dbe6c586e054d7065a30876b31a3618141871d92efc95ce5cdd873809f"
}
MEMBERS=("main.blood","package.blood","policy.blood","tests.blood")
SYMBOLS=("builder_source_version_status_v1","builder_source_semver_matches_v1","blood_thread_enter","blood_thread_leave","blood_last_trap_code","blood_cdylib_last_trap")
def need(ok,why):
 if not ok:raise RuntimeError(why)
def sha(path):
 with Path(path).open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def check_pins():
 for name,h in PINS.items():
  p=ROOT/name
  need(p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(ROOT) and sha(p)==h,"pinned source differs: "+name)
def native():
 need(platform.system()=="Linux" and platform.machine()=="x86_64" and os.uname().machine=="x86_64" and ctypes.sizeof(ctypes.c_void_p)==8,"native Linux x86_64 process required")
 elf(Path("/proc/self/exe"))
def run(argv,env,cwd,rc=0,timeout=300,quiet=False):
 r=subprocess.run([str(x) for x in argv],env=env,cwd=cwd,capture_output=True,timeout=timeout)
 if not quiet or r.returncode!=rc:
  print((r.stdout+r.stderr).decode("utf-8","replace"),end="",flush=True)
 need(r.returncode==rc,"unexpected command status "+str(r.returncode)+" expected "+str(rc)+": "+str(argv[0]))
 return r
def elf(path,shared=False):
 p=Path(path).resolve(strict=True)
 with p.open("rb") as f:b=f.read(64)
 h=native_header(b,"linux-x64")
 need(not shared or h["type"]==3,"not a shared x86_64 ELF: "+p.name)
def vectors():
 # Independent arithmetic oracle, not derived from fixture expectations.
 bases=(-1,0,1,120,2**31-1,2**31)
 reqs=(-2**63,-1,0,1,119,120,121,2**31-2,2**31-1,2**31,2**63-1)
 rows=[(SYMBOLS[0],(b,r),int(b!=r) if 1<=b<=r<=2**31-1 else -1) for b in bases for r in reqs]
 versions=((1,1,10,1,1,10),(1,1,10,1,1,9),(1,1,10,1,2,10),(1,1,10,2,1,10),(0,0,0,0,0,0),(1,1,2**64-1,1,1,2**64-1))
 rows.extend((SYMBOLS[1],v,int(v[:3]==v[3:])) for v in versions)
 need(len(rows)==len(set((s,a) for s,a,w in rows))==72,"wrong fixture census")
 need(hashlib.sha256(json.dumps(rows,separators=(",",":")).encode("ascii")).hexdigest()=="a82624038155ea81dd167c01a9c4c4fd513fde275cb016ceda10c7e225aa9148","independent typed oracle differs")
 return rows
def abi_child(path,digest,fixture):
 native()
 p=Path(path).resolve(strict=True)
 need(sha(p)==digest and sha(fixture)==PINS["blood/tests.blood"],"library or fixture mismatch")
 elf(p,True)
 caller=Path(sys.executable).resolve(strict=True);elf(caller)
 need(os.path.samefile(caller,"/proc/self/exe"),"current process image differs")
 class DlInfo(ctypes.Structure):
  _fields_=[("dli_fname",ctypes.c_char_p),("dli_fbase",ctypes.c_void_p),("dli_sname",ctypes.c_char_p),("dli_saddr",ctypes.c_void_p)]
 dladdr=ctypes.CDLL(None).dladdr;dladdr.argtypes=[ctypes.c_void_p,ctypes.POINTER(DlInfo)];dladdr.restype=ctypes.c_int
 lib=ctypes.CDLL(str(p),mode=os.RTLD_LOCAL|os.RTLD_NOW)
 symbols={}
 for name in SYMBOLS:
  f=getattr(lib,name);address=ctypes.cast(f,ctypes.c_void_p);info=DlInfo()
  need(address.value and dladdr(address,ctypes.byref(info))!=0 and info.dli_fname and info.dli_fbase,"symbol image proof absent")
  image=Path(os.fsdecode(info.dli_fname)).resolve(strict=True)
  need(os.path.samefile(p,image) and sha(image)==digest,"wrong loaded symbol image")
  symbols[name]=f
 spec={SYMBOLS[0]:([ctypes.c_int64]*2,ctypes.c_int32),SYMBOLS[1]:([ctypes.c_uint64]*6,ctypes.c_uint64),SYMBOLS[2]:([],ctypes.c_int32),SYMBOLS[3]:([],None),SYMBOLS[4]:([],ctypes.c_int32),SYMBOLS[5]:([],ctypes.c_int32)}
 for name,(args,typ) in spec.items():symbols[name].argtypes=args;symbols[name].restype=typ
 need(symbols[SYMBOLS[2]]()==0,"Blood thread registration refused")
 counts=[0,0]
 try:
  for name,args,want in vectors():
   got=symbols[name](*args);trap=symbols[SYMBOLS[4]]();dll_trap=symbols[SYMBOLS[5]]()
   need(type(got) is int and got==want and trap==0 and dll_trap==0,"native numeric fixture mismatch or trap")
   counts[0 if name==SYMBOLS[0] else 1]+=1
 finally:symbols[SYMBOLS[3]]()
 need(counts==[66,6] and sha(p)==digest and sha(fixture)==PINS["blood/tests.blood"],"ABI receipt incomplete")
 print(json.dumps(dict(route="linux-x64-native-host",translated=False,actual_loaded_symbol_images=list(symbols),native_calls=sum(counts),signed_calls=counts[0],unsigned_calls=counts[1],both_trap_queries_checked=True,library_sha256=digest,caller_sha256=sha(caller)),sort_keys=True))
def main():
 native();need(os.environ.get("RUNNER_ARCH")=="X64","native hosted x64 runner required");check_pins()
 archive,work=map(lambda p:Path(p).resolve(),sys.argv[1:3]);need(work.is_dir() and not work.is_relative_to(ROOT),"scratch overlaps checkout");profile=json.loads(Path(__file__).with_name("linux-profile.json").read_text(encoding="ascii"))
 tc=work/"toolchain";census(archive,"linux-x64",tc,profile)
 for name in ("blood","blood-dev"):
  p=tc/name;elf(p)
 source=work/"source";source.mkdir()
 for name in MEMBERS:shutil.copyfile(ROOT/"blood"/name,source/name)
 need(len([l for l in (source/"tests.blood").read_text().splitlines() if l.lstrip().startswith("assert ")])==72,"literal fixture count")
 for n in ("home","tmp","cache"):(work/n).mkdir()
 cc=Path(os.environ["BLOOD_CC"]);need(cc.is_absolute() and cc.is_file(),"native clang missing")
 env={"HOME":str(work/"home"),"TMPDIR":str(work/"tmp"),"PATH":str(cc.parent)+":/usr/bin:/bin","BLOOD_TOOLCHAIN":"local","BLOOD_STD_STORE":str(tc/"std-store"),"BLOOD_CC":str(cc),"BLOOD_PKG_CACHE":str(work/"cache"),"BLOOD_OFFLINE":"1","BLOOD_NO_VERDICT_CACHE":"1","SOURCE_DATE_EPOCH":"0"}
 python=Path(sys.executable).resolve(strict=True)
 cli=[python,"-B",ROOT/"blood/host_metadata.py","--repo",ROOT]
 for opts,want in (([],120),(["--requested-version-code","121"],121)):
  r=run(cli+opts,env,source,quiet=True)
  expected=dict(desktop_builder="1.1.10",android_builder="1.1.10",matches=True,source_builder_code=120,requested_source_code=want,metadata_only=True)
  need(not r.stderr and json.loads(r.stdout)==expected,"original host metadata does not match")
 r=subprocess.run([str(x) for x in cli+["--requested-version-code","119"]],cwd=source,env=env,capture_output=True,timeout=20)
 need(r.returncode!=0 and not r.stdout and b"invalid requested code" in r.stderr,"downgrade rejection mismatch")
 b=tc/"blood"
 r=run([b,"--version"],env,source)
 need(r.stdout.decode("utf-8","strict").strip()==profile["banner"] and not r.stderr,"wrong compiler banner")
 run([b,"check","--offline"],env,source);run([b,"--frozen","check","--offline"],env,source)
 for engine,mode in (("vm","--dev"),("native","--dev"),("native","--release")):
  r=run([b,"--frozen","test","--engine",engine,mode,"--offline"],env,source)
  need(b"picked=5 executed=5 passed=5 failed=0 skipped=0 refused=0" in r.stdout+r.stderr,"incomplete metadata suite")
 smoke=source/"component-smoke";dylib=source/"component.so";hdr=source/"component.h"
 run([b,"--frozen","build","--emit","exe","--release","--offline","-o",smoke],env,source);elf(smoke)
 r=run([smoke],env,source);need(r.stdout==b"Source metadata preflight only.\n" and not r.stderr,"native executable output differs")
 run([b,"--frozen","build","--emit","cdylib","--emit-header",hdr,"--release","--offline","-o",dylib],env,source);elf(dylib,True)
 run(["/usr/bin/readelf","-d",dylib],env,source)
 digest,header_sha=sha(dylib),sha(hdr);need(header_sha=="880b19eed851129b88d2fd8df615811301ddae9469bd6e5e2d61d08103c58b03","generated interface differs from prior native proofs");text=hdr.read_text(encoding="utf-8")
 need(all(re.search(r"\b"+re.escape(s)+r"\s*\(",text) for s in SYMBOLS),"generated header incomplete")
 child_env={k:env[k] for k in ("PATH","HOME","TMPDIR")}
 r=run([python,"-B",Path(__file__).resolve(),"--abi-child",dylib,digest,source/"tests.blood"],child_env,source,quiet=True)
 need(not r.stderr,"unexpected ABI child diagnostics")
 result=json.loads(r.stdout)
 expected=dict(route="linux-x64-native-host",translated=False,actual_loaded_symbol_images=list(SYMBOLS),native_calls=72,signed_calls=66,unsigned_calls=6,both_trap_queries_checked=True,library_sha256=digest,caller_sha256=sha(python))
 need(result==expected and type(result["native_calls"]) is int and result["translated"] is False and result["both_trap_queries_checked"] is True,"Python ABI receipt mismatch")
 print(json.dumps(result,sort_keys=True))
 probe=Path(__file__).with_name("metadata_consumer.c");probe_sha=sha(probe);negative={};positive=0
 for variant,define,rc,eo,ee in (("positive",None,0,["Metadata C11 consumer: 72 checked calls (66 signed, 6 unsigned)"],[]),("negative_signed","NEGATIVE_STATUS",4,[],["metadata C consumer: signed fixture mismatch"]),("negative_unsigned","NEGATIVE_SEMVER",5,[],["metadata C consumer: unsigned fixture mismatch"])):
  exe=source/variant
  argv=[cc,"-std=c11","-Wall","-Wextra","-Werror","-I",source]
  if define:argv.append("-D"+define)
  run(argv+[probe,"-ldl","-o",exe],env,source);elf(exe)
  r=run([exe,dylib],child_env,source,rc=rc)
  need(r.stdout.decode("utf-8","strict").splitlines()==eo and r.stderr.decode("utf-8","strict").splitlines()==ee,"C11 consumer outcome differs")
  need(sha(dylib)==digest and sha(hdr)==header_sha and sha(probe)==probe_sha,"producer/consumer bytes changed")
  if rc==0:positive=72
  negative[variant]=dict(expected_rc=rc,actual_rc=r.returncode,executable_sha256=sha(exe))
 need(positive==72,"actual positive consumer incomplete");check_pins()
 need(all(sha(source/n)==PINS["blood/"+n] for n in MEMBERS),"staged source changed")
 need(all(sha(tc/name)==profile["members"][name]["sha256"] for name in ("blood","blood-dev")),"compiler image drift")
 for name,row in profile["members"].items():
  if name.startswith("std-store/") and row["type"]=="file":
   p=tc/name;need(p.stat().st_size==row["bytes"] and p.stat().st_mtime_ns==int(row["mtime_ns"]) and sha(p)==row["sha256"],"store changed")
 print(json.dumps(dict(scope="builder source metadata only",source_ref="4db147ac0f710a59ae9112c033b5b13bfe51523e",proof_parent="fcaecb9b4e9114e50675f2831b5f620f59c3d475",checkout_commit=os.environ.get("GITHUB_SHA"),actual_native_linux_x64=True,vector_sha256="a82624038155ea81dd167c01a9c4c4fd513fde275cb016ceda10c7e225aa9148",compiler=profile["banner"],compiler_sha256=sha(b),store=profile["store_sha256"],store_files=profile["store_files"],store_bytes=profile["store_bytes"],archive_sha256=profile["archive_sha256"],version="1.1.10",source_builder_code=120,host_cli_cases=3,suite_runs=3,suite_each=5,native_python=result,native_c_calls=positive,native_c_controls=negative,consumer_source_sha256=probe_sha,header_sha256=header_sha,library_sha256=digest,smoke_sha256=sha(smoke),game_material_read=False,apk_built=False,installer_executed=False,release=False),sort_keys=True))
if __name__=="__main__":
 if len(sys.argv)==5 and sys.argv[1]=="--abi-child":abi_child(*sys.argv[2:5])
 else:main()
