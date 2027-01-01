"""Native Windows x64 builder source metadata only. No game or APK builds."""
import ctypes,json,os,re,shutil,subprocess,sys
from ctypes import wintypes
from pathlib import Path
from stage030 import stage,sha,need,run
ROOT=Path(__file__).resolve().parents[2]
PINS={"blood/main.blood":"79d6119d888aa16cd60ad1432a5dcf49419514e9636b82a4453d81f485a1ee34","blood/package.blood":"655da382e0b3aeb3734326cfd1e96e3f7955c8307eb8652960996be2299b13da","blood/policy.blood":"b4eac4a5991d5f7c0beaf8959ad5eea824299cb7c5f9fa88366e3458b0201fa4","blood/tests.blood":"8069af702ac1127c9a77ac29cdf4e518527484327e2ce520b767a44d4529c98c","blood/host_metadata.py":"d91d5b56748acf3e3e41232dc22818724fb6638f4b0c7445e654fd1b8d577c32","installer/gos_setup/__init__.py":"a72befe6b35f5d005c7db50a7cf95da18be943b90b1290ac22413cc5e21848ab","android-builder/app/build.gradle.kts":"a4af5e757629a6b09499515640b077646d36c78875284375f428ce50e603dec8","blood/windows/ci_windows.py":"1d03833c9b3ee9f550fbc5491064bdf5199a3a01800e1c7022e0b5e53188227e","blood/windows/pe_probe.py":"d7be789fff9b3d47cc5b3a2ec03e93c7d070e69f0137e1fa888ee918247dd953","blood/windows/win_observe.py":"6fae5cfa6be645d4a861e4e8e0f5facfab04aa3e162d0222633b0d3d3ce28bbc","blood/windows/stage_archive.py":"c75ba1f6cd11c2289af0c4dcf1ba6ad1ebe89a56c54ee340159e3ee6c7c69533","blood/windows/pins-windows.json":"9bbacf2d8fadd5a6b6038d033afa4db4d7c7f32e9ec57fe3fc07261a3509a2d7"}
SYMBOLS=("builder_source_version_status_v1","builder_source_semver_matches_v1","blood_thread_enter","blood_thread_leave","blood_last_trap_code","blood_cdylib_last_trap")
def check_pins():
 for n,h in PINS.items():
  p=ROOT/n;need(p.is_file() and not p.is_symlink() and sha(p)==h,"exact source differs: "+n)
def helpers():
 check_pins();sys.path.insert(0,str(ROOT/"blood/windows"));import ci_windows,pe_probe,win_observe
 return ci_windows,pe_probe,win_observe
def worker(d):
 ci,pe,_=helpers();host=ci.native_x64();raw=d/"component.dll";need(raw.is_file() and not raw.is_symlink(),"not actual DLL");p=raw.resolve(strict=True);before=pe.inspect(p);abi=pe.inprocess_pair(host["host_machine"],host["process_machine"],host["caller"],before);need(abi["route"]=="windows-x64-native-host","not native x64")
 lib=ctypes.CDLL(str(p),winmode=0x100|0x800);kernel=ctypes.WinDLL("kernel32.dll",use_last_error=True);fn=kernel.GetModuleFileNameW;fn.argtypes=[wintypes.HMODULE,wintypes.LPWSTR,wintypes.DWORD];fn.restype=wintypes.DWORD;buf=ctypes.create_unicode_buffer(32768);n=fn(lib._handle,buf,len(buf));need(0<n<len(buf)-1 and os.path.samefile(buf.value,p) and sha(Path(buf.value))==before["sha256"],"loaded DLL identity differs")
 for name in ("blood_thread_enter","blood_last_trap_code","blood_cdylib_last_trap"):
  f=getattr(lib,name);f.argtypes=[];f.restype=ctypes.c_int32
 lib.blood_thread_leave.argtypes=[];lib.blood_thread_leave.restype=None
 rows=ci.parse_vectors(d,"builder_source_id",72);spec={SYMBOLS[0]:([ctypes.c_int64]*2,ctypes.c_int32),SYMBOLS[1]:([ctypes.c_uint64]*6,ctypes.c_uint64)}
 need(sum(s==SYMBOLS[0] for s,*_ in rows)==66 and sum(s==SYMBOLS[1] for s,*_ in rows)==6,"fixture counts")
 functions={}
 for sym,(args,typ) in spec.items():
  f=getattr(lib,sym);f.argtypes=args;f.restype=typ;functions[sym]=f
 need(lib.blood_thread_enter()==0,"registration failed");calls=0
 try:
  for sym,args,want,typ in rows:
   need(typ is spec[sym][1] and len(args)==len(spec[sym][0]),"wrong fixture ABI");got=functions[sym](*args);trap=lib.blood_last_trap_code();dll_trap=lib.blood_cdylib_last_trap();need(trap==0 and dll_trap==0 and got==want,"actual fixture mismatch or trap");calls+=1
 finally:lib.blood_thread_leave()
 need(calls==72 and sha(p)==before["sha256"] and sha(d/"tests.blood")==PINS["blood/tests.blood"],"incomplete fixture")
 print(json.dumps(dict(native_dll_calls=calls,signed_calls=66,unsigned_calls=6,actual_loaded_dll_matches=True,both_trap_queries_checked=True,actual_caller_dll_abi=abi["route"],caller_sha256=abi["caller_sha256"],dll_sha256=abi["dll_sha256"]),sort_keys=True))
def observe(obs,exe,args,work,env,rc=0):
 proof,out,err=obs.run_observed(exe,args,work,env,0x8664,0x8664,timeout=300)
 need(proof["rc"]==rc and proof["actual_image_matches"] is True and proof["process_executed"] is True and proof["architecture"]["route"]=="windows-x64-native-host" and proof["image"]["sha256"]==sha(exe),"unexpected native child outcome");return proof,out,err
def main():
 ci,pe,obs=helpers();ci.native_x64();archive,tc,scratch=map(lambda x:Path(x).resolve(),sys.argv[1:4]);pin=json.loads(Path(__file__).with_name("full-census.json").read_text());stage(archive,tc,pin)
 signer=scratch/"verify-signature.ps1";signer.write_text("param([string]$p) $s=Get-AuthenticodeSignature -LiteralPath $p; if ($s.Status -ne 'Valid' -or !$s.TimeStamperCertificate -or $s.SignerCertificate.Subject -notmatch 'Anomaly Innovations') { exit 1 }; Write-Output 'Official signed compiler trust PASS'",encoding="utf-8")
 for name in pin["profile"]["exe"]:run(["pwsh","-NoProfile","-File",signer,tc/name],os.environ.copy(),scratch)
 work=scratch/"source";work.mkdir();members=("main.blood","package.blood","policy.blood","tests.blood")
 for n in members:shutil.copyfile(ROOT/"blood"/n,work/n)
 env=ci.isolated_sdk_env(os.environ)
 for n in ("home","tmp","cache"):(scratch/n).mkdir()
 env.update(HOME=str(scratch/"home"),USERPROFILE=str(scratch/"home"),LOCALAPPDATA=str(scratch/"home"),APPDATA=str(scratch/"home"),TEMP=str(scratch/"tmp"),TMP=str(scratch/"tmp"),BLOOD_PKG_CACHE=str(scratch/"cache"),BLOOD_TOOLCHAIN="local",BLOOD_STD_STORE=str(tc/"share/blood/std-store"),BLOOD_CC=os.environ["BLOOD_CC"],BLOOD_OFFLINE="1",BLOOD_NO_VERDICT_CACHE="1",SOURCE_DATE_EPOCH="0")
 python=Path(sys.executable);host_cli=[str(python),"-B",str(ROOT/"blood/host_metadata.py"),"--repo",str(ROOT)]
 for opts,want in (([],120),(["--requested-version-code","121"],121)):
  p=subprocess.run(host_cli+opts,env=env,cwd=work,capture_output=True,timeout=20);expected=dict(desktop_builder="1.1.10",android_builder="1.1.10",matches=True,source_builder_code=120,requested_source_code=want,metadata_only=True);need(p.returncode==0 and not p.stderr and json.loads(p.stdout)==expected,"host metadata report differs")
 p=subprocess.run(host_cli+["--requested-version-code","119"],env=env,cwd=work,capture_output=True,timeout=20);need(p.returncode!=0 and not p.stdout,"unexpected downgrade")
 b=tc/"bin/blood.exe";_,out,err=observe(obs,b,["--version"],work,env);need(not err and out.decode("utf-8","strict").strip()==pin["expected_upstream_banner"],"wrong compiler")
 run([b,"check","--offline"],env,work);run([b,"--frozen","check","--offline"],env,work)
 for engine,mode in (("vm","--dev"),("native","--dev"),("native","--release")):
  t=run([b,"--frozen","test","--engine",engine,mode,"--offline"],env,work);need("picked=5 executed=5 passed=5 failed=0 skipped=0 refused=0" in t,"incomplete metadata suite")
 smoke=work/"component-smoke.exe";dll=work/"component.dll";hdr=work/"component.h"
 run([b,"--frozen","build","--target","windows-x64","--emit","exe","--release","--offline","-o",smoke],env,work);_,out,err=observe(obs,smoke,[],work,env);need(out in (b"Source metadata preflight only.\n",b"Source metadata preflight only.\r\n") and not err,"wrong smoke output")
 run([b,"--frozen","build","--target","windows-x64","--emit","cdylib","--emit-header",hdr,"--release","--offline","-o",dll],env,work)
 dll_sha,hdr_sha=sha(dll),sha(hdr);text=hdr.read_text(encoding="utf-8");need(all(re.search(r"\b"+re.escape(s)+r"\s*\(",text) for s in SYMBOLS),"incomplete generated header")
 proof,out,err=observe(obs,python,["-B",str(Path(__file__).resolve()),"--worker",str(work)],work,env);need(not err,"unexpected worker stderr");result=json.loads(out);need(result["native_dll_calls"]==72 and result["signed_calls"]==66 and result["unsigned_calls"]==6 and result["actual_loaded_dll_matches"] is True and result["both_trap_queries_checked"] is True and result["actual_caller_dll_abi"]=="windows-x64-native-host" and result["dll_sha256"]==dll_sha and result["caller_sha256"]==proof["image"]["sha256"],"incomplete worker receipt")
 probe=Path(__file__).with_name("metadata_consumer.c");probe_sha=sha(probe);cl=shutil.which("cl.exe",path=env["PATH"]);need(cl,"preinstalled x64 MSVC C compiler required");cons={}
 for variant,define,rc,eo,ee in (("positive",None,0,["Metadata C11 consumer: 72 checked calls (66 signed, 6 unsigned)"],[]),("negative_signed","NEGATIVE_STATUS",4,[],["metadata C consumer: signed fixture mismatch"]),("negative_unsigned","NEGATIVE_SEMVER",5,[],["metadata C consumer: unsigned fixture mismatch"])):
  exe=work/(variant+".exe");obj=work/(variant+".obj");cmd=[cl,"/nologo","/std:c11","/TC","/MD","/W4","/WX","/I"+str(work),"/Fo:"+str(obj),"/Fe:"+str(exe)]
  if define:cmd.append("/D"+define)
  run([*cmd,probe],env,work);_,out,err=observe(obs,exe,[str(dll)],work,env,rc);need(out.decode("utf-8","strict").splitlines()==eo and err.decode("utf-8","strict").splitlines()==ee,"C consumer outcome differs");need(sha(dll)==dll_sha and sha(hdr)==hdr_sha and sha(probe)==probe_sha,"consumer or producer changed");cons[variant]=dict(rc=rc,sha256=sha(exe))
 check_pins();need(all(sha(work/n)==PINS["blood/"+n] for n in members),"staged source changed")
 print(json.dumps(dict(scope="builder source metadata only",fixture_ref="4db147ac0f710a59ae9112c033b5b13bfe51523e",compiler=pin["expected_upstream_banner"],store=pin["store"],version="1.1.10",source_builder_code=120,host_cli_cases=3,suite_runs=3,suite_each=5,native_python=result,native_c_calls=72,native_c_controls=cons,consumer_source_sha256=probe_sha,header_sha256=hdr_sha,dll_sha256=dll_sha,smoke_sha256=sha(smoke),game_material_read=False,apk_built=False,release=False),sort_keys=True))
if __name__=="__main__":
 if len(sys.argv)==3 and sys.argv[1]=="--worker":worker(Path(sys.argv[2]).resolve())
 else:main()
