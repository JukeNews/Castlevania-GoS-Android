"""Private candidate: metadata-only native Windows ARM64 numeric proof.
No game/translation/Android runtime, builder executable, device, release, or installation.
Requires separate authorization to execute the proposed workflow.
"""
from __future__ import annotations
import argparse,hashlib,json,os,re,shutil,stat,struct,subprocess,sys,tempfile,types
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
BASE="4db147ac0f710a59ae9112c033b5b13bfe51523e"
BASE_TREE="63a4faa84e8f075c836d372ca1bb1b5c5867b20b"
BRANCH="verify/builder-metadata-native-arm64-028-r2"
SCRIPT="blood/windows/native_arm64_metadata_proof.py"
WORKFLOW=".github/workflows/blood-native-arm64-metadata-proof.yml"
TARGET="aarch64-pc-windows-msvc"
ARM=0xAA64
X64=0x8664
ARCHIVE_SHA="096ab95093b94792736121437f43f5eed7a240d14030196c126db79dd1f6aa0b"
ARCHIVE_SIZE=129425723
COMPILER_SHA="e2a1d678905cff4d0b4b49f8431a51142958643cea372db82a0faef96617b911"
COMPILER_BANNER="blood 0.0.28 (#905363dd, store vintage #b6a0044a)"
STORE_EXPECTED={"files":31,"bytes":173197749,"proof_times":22,"manifest_sha256":"15e3784c1d7cfc9f69f74c7c8b9c4c44d11491e0fe038a0eea5667a346c59698"}
VECTOR_SHA="f8f73965429cdcf1a0529998562c5f078e7f7fe0c3565f284175f3a54c72cf11"
SOURCE_PINS={
  "LICENSE": "78fefd8c43863fbf2f9e37f40c163fe71b9c03beea7d7868e9b54700f6e1a3e4",
  "README.md": "630980616b865f86bfce33d13ba018cb6b1e80e25e59ecbcc283a99b22df2f06",
  "ci_metadata.py": "40cee1f60b98e27d29da6f6edf888ac1e62f89594048c3d318854090453e62d0",
  "host_metadata.py": "d91d5b56748acf3e3e41232dc22818724fb6638f4b0c7445e654fd1b8d577c32",
  "main.blood": "79d6119d888aa16cd60ad1432a5dcf49419514e9636b82a4453d81f485a1ee34",
  "package.blood": "655da382e0b3aeb3734326cfd1e96e3f7955c8307eb8652960996be2299b13da",
  "policy.blood": "b4eac4a5991d5f7c0beaf8959ad5eea824299cb7c5f9fa88366e3458b0201fa4",
  "tests.blood": "8069af702ac1127c9a77ac29cdf4e518527484327e2ce520b767a44d4529c98c"
}
HELPERS={
  "ci_windows.py": "1d03833c9b3ee9f550fbc5491064bdf5199a3a01800e1c7022e0b5e53188227e",
  "pe_probe.py": "d7be789fff9b3d47cc5b3a2ec03e93c7d070e69f0137e1fa888ee918247dd953",
  "pins-windows.json": "9bbacf2d8fadd5a6b6038d033afa4db4d7c7f32e9ec57fe3fc07261a3509a2d7",
  "stage_archive.py": "c75ba1f6cd11c2289af0c4dcf1ba6ad1ebe89a56c54ee340159e3ee6c7c69533",
  "win_observe.py": "6fae5cfa6be645d4a861e4e8e0f5facfab04aa3e162d0222633b0d3d3ce28bbc"
}
METADATA_PINS={
"installer/gos_setup/__init__.py":"a72befe6b35f5d005c7db50a7cf95da18be943b90b1290ac22413cc5e21848ab",
"android-builder/app/build.gradle.kts":"a4af5e757629a6b09499515640b077646d36c78875284375f428ce50e603dec8"}
COMPILE_NAMES=("main.blood","package.blood","policy.blood","tests.blood")
NOTICES={
"LICENSE":"b1fe69afe2f6fe0884efc8936dab69bbdf3a319b3828a965ee1304fbd6a60021",
"THIRD-PARTY-NOTICES.md":"64e61d840d0c7d7ed629eccf392f2845a9e1ab32f03d3ea94bc3eb0575fc179d",
"UNICODE-LICENSE.txt":"e7a93b009565cfce55919a381437ac4db883e9da2126fa28b91d12732bc53d96"}
C_CALLER="/* Original version metadata proof-only caller. No application/game data. */\n#define WIN32_LEAN_AND_MEAN\n#define _WIN32_WINNT 0x0A00\n#define _CRT_SECURE_NO_WARNINGS\n#include <windows.h>\n#include <stdint.h>\n#include <stddef.h>\n#include <stdio.h>\n#include <string.h>\n#include <wchar.h>\n#include \"component.h\"\n#if !defined(_M_ARM64) || defined(_M_ARM64EC) || defined(_M_X64) || defined(__arm64ec__)\n#error \"Pure native ARM64 Windows caller required\"\n#endif\n_Static_assert(sizeof(void *)==8 && sizeof(size_t)==8,\"64-bit ABI\");\n_Static_assert(sizeof(int64_t)==8 && sizeof(uint64_t)==8 && sizeof(int32_t)==4,\"fixed widths\");\ntypedef int32_t (*status_fn)(int64_t,int64_t);\ntypedef uint64_t (*match_fn)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);\ntypedef int32_t (*i32_fn)(void);\ntypedef void (*void_fn)(void);\ntypedef const char *(*msg_fn)(void);\n_Static_assert(_Generic(&builder_source_version_status_v1,status_fn:1,default:0),\"generated status signature\");\n_Static_assert(_Generic(&builder_source_semver_matches_v1,match_fn:1,default:0),\"generated semver signature\");\n_Static_assert(_Generic(&blood_thread_enter,i32_fn:1,default:0),\"generated enter signature\");\n_Static_assert(_Generic(&blood_thread_leave,void_fn:1,default:0),\"generated leave signature\");\n_Static_assert(_Generic(&blood_last_trap_code,i32_fn:1,default:0),\"generated trap signature\");\n_Static_assert(_Generic(&blood_cdylib_last_trap,i32_fn:1,default:0),\"generated trap flag signature\");\n_Static_assert(_Generic(&blood_last_trap_msg,msg_fn:1,default:0),\"generated msg signature\");\n_Static_assert(sizeof(FARPROC)==sizeof(status_fn) && sizeof(FARPROC)==sizeof(match_fn) &&\n sizeof(FARPROC)==sizeof(i32_fn) && sizeof(FARPROC)==sizeof(void_fn) && sizeof(FARPROC)==sizeof(msg_fn),\"native function pointer representation\");\n#define CODES 66u\n#define VERSIONS 6u\n#define WPATH 32768u\nstruct code_row { int64_t base,requested; };\nstruct semver_row { uint64_t a[6]; };\nstruct code_result { int32_t result,trap,flag; };\nstruct semver_result { uint64_t result; int32_t trap,flag; };\n_Static_assert(sizeof(struct code_row)==16 && sizeof(struct semver_row)==48 &&\n sizeof(struct code_result)==12 && sizeof(struct semver_result)==16,\"exact wire format\");\nstatic struct code_row codes[CODES];\nstatic struct semver_row versions[VERSIONS];\nstatic struct code_result code_out[CODES];\nstatic struct semver_result version_out[VERSIONS];\nstatic int failure(const char *reason) { fprintf(stderr,\"metadata proof: %s\\n\",reason); return 1; }\nstatic int sibling(wchar_t *out,const wchar_t *dir,const wchar_t *name) {\n int n=swprintf(out,WPATH,L\"%ls\\\\%ls\",dir,name);\n return n>0 && (size_t)n<WPATH;\n}\nstatic int owned_export(HMODULE dll,const char *name,void *out,size_t size) {\n FARPROC raw=GetProcAddress(dll,name); HMODULE owner=NULL;\n if(!raw||size!=sizeof raw||\n    !GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,(LPCWSTR)(uintptr_t)raw,&owner)||owner!=dll) return 0;\n memcpy(out,&raw,size); return 1;\n}\nstatic int read_fixtures(const wchar_t *path) {\n FILE *f=_wfopen(path,L\"rb\"); if(!f) return 0;\n size_t nc=fread(codes,sizeof codes[0],CODES,f);\n size_t nv=fread(versions,sizeof versions[0],VERSIONS,f);\n int other=fgetc(f),good=nc==CODES&&nv==VERSIONS&&other==EOF&&!ferror(f);\n if(fclose(f)!=0) good=0;\n return good;\n}\nstatic int write_results(const wchar_t *path) {\n FILE *f=_wfopen(path,L\"wb\");if(!f)return 0;\n int good=fwrite(code_out,sizeof code_out[0],CODES,f)==CODES &&\n          fwrite(version_out,sizeof version_out[0],VERSIONS,f)==VERSIONS;\n if(fclose(f)!=0)good=0;\n return good;\n}\nstatic int write_path(const wchar_t *path,const wchar_t *module) {\n char utf8[WPATH*3];\n int n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,module,-1,utf8,sizeof utf8,NULL,NULL);\n if(n<=1)return 0;\n FILE *f=_wfopen(path,L\"wb\");if(!f)return 0;\n int good=fwrite(utf8,1,(size_t)n-1,f)==(size_t)n-1;\n if(fclose(f)!=0)good=0;\n return good;\n}\nint main(void) {\n USHORT pm=0xffff,host=0xffff;\n if(!IsWow64Process2(GetCurrentProcess(),&pm,&host)||pm!=0||host!=0xAA64)\n  return failure(\"actual native ARM64 process required\");\n wchar_t dir[WPATH],dll_path[WPATH],actual[WPATH],fixture[WPATH],result_path[WPATH],module_path[WPATH];\n DWORD n=GetModuleFileNameW(NULL,dir,WPATH);if(!n||n>=WPATH)return failure(\"caller image path\");\n wchar_t *slash=wcsrchr(dir,L'\\\\');\n if(!slash)return failure(\"caller directory\");\n *slash=L'\\0';\n if(!sibling(dll_path,dir,L\"builder-metadata-windows-arm64.dll\")||\n !sibling(fixture,dir,L\"metadata-fixtures.bin\")||!sibling(result_path,dir,L\"metadata-results.bin\")||\n !sibling(module_path,dir,L\"loaded-module-path.txt\"))return failure(\"isolated paths\");\n if(!read_fixtures(fixture))return failure(\"exact synthetic fixture length\");\n HMODULE dll=LoadLibraryExW(dll_path,NULL,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);\n if(!dll)return failure(\"native candidate DLL load refused\");\n n=GetModuleFileNameW(dll,actual,WPATH);\n if(!n||n>=WPATH||_wcsicmp(actual,dll_path)!=0)return failure(\"actual DLL path does not match exact sibling\");\n status_fn status;match_fn matches;i32_fn enter_fn,trap_fn,flag_fn;void_fn leave_fn;msg_fn message_fn;\n if(!owned_export(dll,\"builder_source_version_status_v1\",&status,sizeof status)||\n !owned_export(dll,\"builder_source_semver_matches_v1\",&matches,sizeof matches)||\n !owned_export(dll,\"blood_thread_enter\",&enter_fn,sizeof enter_fn)||\n !owned_export(dll,\"blood_thread_leave\",&leave_fn,sizeof leave_fn)||\n !owned_export(dll,\"blood_last_trap_code\",&trap_fn,sizeof trap_fn)||\n !owned_export(dll,\"blood_cdylib_last_trap\",&flag_fn,sizeof flag_fn)||\n !owned_export(dll,\"blood_last_trap_msg\",&message_fn,sizeof message_fn))return failure(\"generated ABI export ownership\");\n int32_t enter_rc=enter_fn();if(enter_rc!=0)return failure(\"thread registration refused\");\n for(uint32_t i=0;i<CODES;++i) {\n  code_out[i].result=status(codes[i].base,codes[i].requested);\n  code_out[i].trap=trap_fn();code_out[i].flag=flag_fn();\n }\n for(uint32_t i=0;i<VERSIONS;++i) {\n  uint64_t *x=versions[i].a;version_out[i].result=matches(x[0],x[1],x[2],x[3],x[4],x[5]);\n  version_out[i].trap=trap_fn();version_out[i].flag=flag_fn();\n }\n leave_fn();\n if(!write_results(result_path)||!write_path(module_path,actual))return failure(\"proof output\");\n printf(\"{\\\"host_machine\\\":%u,\\\"process_machine\\\":%u,\\\"thread_id\\\":%u,\\\"enter_rc\\\":%d,\\\"left\\\":1,\\\"code_rows\\\":%u,\\\"semver_rows\\\":%u,\\\"export_owners_verified\\\":7}\\n\",\n (unsigned)host,(unsigned)pm,(unsigned)GetCurrentThreadId(),enter_rc,CODES,VERSIONS);\n /* Process-lifetime DLL only; no FreeLibrary/unload claim. */\n return 0;\n}\n"
PURE={"load-config-absent","load-config-older-than-CHPE-field","no-CHPE-pointer-in-declared-load-config"}
RUNTIME={"kernel32.dll","ntdll.dll","vcruntime140.dll","vcruntime140_1.dll","ucrtbase.dll",
"api-ms-win-core-synch-l1-2-0.dll","api-ms-win-crt-environment-l1-1-0.dll","api-ms-win-crt-heap-l1-1-0.dll",
"api-ms-win-crt-locale-l1-1-0.dll","api-ms-win-crt-math-l1-1-0.dll","api-ms-win-crt-runtime-l1-1-0.dll",
"api-ms-win-crt-stdio-l1-1-0.dll","api-ms-win-crt-string-l1-1-0.dll","api-ms-win-crt-convert-l1-1-0.dll"}
ALLOWED={"PATH","PATHEXT","SystemRoot","WINDIR","SystemDrive","ComSpec","ProgramFiles","ProgramFiles(x86)","ProgramW6432","INCLUDE","LIB","LIBPATH","VSINSTALLDIR","VCINSTALLDIR","VCToolsInstallDir","WindowsSdkDir","WindowsSDKVersion","UniversalCRTSdkDir","UCRTVersion","VSCMD_ARG_TGT_ARCH","VSCMD_ARG_HOST_ARCH"}
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def hashfile(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def canonical(obj):return (json.dumps(obj,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+"\n").encode("ascii")
def native_int(v,n):return type(v) is int and v==n
def pure(im,digest,dll=False):
    need(native_int(im["machine"],ARM) and im["format"]=="PE32+" and im["dll"] is dll,"wrong native ARM64 image role")
    need(im["hybrid_evidence"] in PURE and im["dynamic_reloc_table_present"] is False,"hybrid or dynamic relocation evidence")
    need(im["sha256"]==digest,"PE digest mismatch")
def observed_record(res,digest,out,err):
    im=res["image"];a=res["architecture"];pure(im,digest)
    need(res["actual_image_matches"] is True and res["process_executed"] is True,"actual child not executed/pinned")
    need(native_int(a["artifact_machine"],ARM) and native_int(a["host_machine"],ARM) and native_int(a["reported_process_machine"],0),"actual child/host not native ARM64")
    need(a["route"]=="windows-arm64-abi-observation-held" and a["native_arm64_qualified"] is False and a["execution_verified"] is False,"unexpected base observer scope")
    rc=res["rc"];need(type(rc) is int and 0<=rc<=0xffffffff,"invalid child status")
    return {"rc":rc,"stdout_sha256":sha(out),"stderr_sha256":sha(err),"image_sha256":digest,
            "artifact_machine":im["machine"],"host_machine":a["host_machine"],"process_machine":a["reported_process_machine"],"actual_image_matches":True,"process_executed":True}
def direct_imports(path):
    b=path.read_bytes()
    def u(o,n):
        need(0<=o and o+n<=len(b),"truncated PE field");return int.from_bytes(b[o:o+n],"little")
    pe=u(0x3c,4);need(b[pe:pe+4]==b"PE\0\0","invalid PE")
    n=u(pe+6,2);sz=u(pe+20,2);o=pe+24
    need(u(o,2)==0x20b and sz>=112,"not PE32+")
    dirs=u(o+108,4);need(dirs*8<=sz-112,"PE directories out of range")
    t=o+sz;sec=[(u(t+40*i+12,4),u(t+40*i+20,4),u(t+40*i+16,4)) for i in range(n)]
    def at(rva,size):
        matches=[raw+rva-va for va,raw,count in sec if va<=rva and rva-va+size<=count]
        need(len(matches)==1,"unmapped/ambiguous PE RVA");x=matches[0];u(x,size) if size<=8 else need(x+size<=len(b),"truncated PE extent")
        return x
    def directory(i):return (u(o+112+8*i,4),u(o+116+8*i,4)) if i<dirs else (0,0)
    need(directory(4)==directory(13)==directory(14)==(0,0),"signature, delay imports, or CLR metadata outside native unsigned gate")
    rva,size=directory(1);need(rva>0 and size>=20 and size<=65536,"unexpected import directory")
    pos=at(rva,size);names=[];ended=False
    for off in range(pos,pos+size-19,20):
        if b[off:off+20]==b"\0"*20:ended=True;break
        name_rva=u(off+12,4);name_pos=at(name_rva,1);end=b.find(b"\0",name_pos,name_pos+256)
        need(end>name_pos,"bad PE import DLL name")
        name=b[name_pos:end].decode("ascii").lower();need(re.fullmatch(r"[a-z0-9_.-]+\.dll",name) is not None,"invalid DLL name")
        need(at(name_rva,end-name_pos+1)==name_pos,"unbacked import name")
        names.append(name)
    need(ended and names and len(set(names))==len(names),"unterminated or duplicate import entries")
    unexpected=[n for n in names if n not in RUNTIME and re.fullmatch(r"api-ms-win-crt-[a-z0-9-]+\.dll",n) is None]
    need(not unexpected and "kernel32.dll" in names,"unexpected direct DLL imports: "+repr(unexpected))
    return sorted(names)

def llvm_printed_tokens(line):
    """LLVM22 Command::Print / sys::printArg: quoted args escape backslash, quote and dollar."""
    tokens=[];i=0
    while i<len(line):
        if line[i].isspace():i+=1;continue
        if line[i]=='"':
            i+=1;buf=[]
            while i<len(line) and line[i]!='"':
                if line[i]=='\\':
                    i+=1;need(i<len(line) and line[i] in ('"','\\','$'),"unexpected LLVM quoted escape")
                buf.append(line[i]);i+=1
            need(i<len(line) and line[i]=='"',"unterminated LLVM argument");i+=1
            need(i==len(line) or line[i].isspace(),"ambiguous LLVM token boundary")
            tokens.append("".join(buf));continue
        j=i
        while i<len(line) and not line[i].isspace(): i+=1
        tokens.append(line[j:i])
    return tokens
def dry_plan(raw,clang,lld):
    """Check actual executable and target switches, not incidental arm64 path spellings."""
    import ntpath
    need(len(raw)<=64*1024,"unexpectedly large Clang dry plan")
    def path(s):return ntpath.normcase(ntpath.normpath(str(s)))
    commands=[llvm_printed_tokens(line.strip()) for line in raw.decode("utf-8","strict").splitlines() if line.lstrip().startswith('"')]
    need(len(commands)==2 and all(commands),"expected exactly one cc1 and one link command")
    cc,link=commands
    need(ntpath.isabs(cc[0]) and path(cc[0])==path(clang) and cc.count("-cc1")==1,"wrong Clang cc1 executable")
    need(cc.count("-triple")==1 and cc.index("-triple")+1<len(cc),"missing/duplicate cc1 target")
    triple=cc[cc.index("-triple")+1]
    need(re.fullmatch(r"aarch64-pc-windows-msvc(?:[0-9]+(?:\.[0-9]+)*)?",triple,re.I) is not None,"cc1 target is not plain Windows AArch64 MSVC")
    # LLVM22 on Windows actually prints the absolute sibling without ".exe".
    # Admit exactly that spelling, never a PATH lookup or another executable.
    shown=link[0];want=str(lld)
    need(ntpath.isabs(shown) and ntpath.isabs(want) and ntpath.basename(want).lower()=="lld-link.exe","wrong lld-link absolute path")
    suffix=ntpath.splitext(shown)[1].lower()
    need(suffix in ("",".exe"),"wrong lld-link executable suffix")
    candidate=shown+".exe" if not suffix else shown
    need(path(candidate)==path(want),"wrong lld-link executable")
    if sys.platform=="win32":
        # The extensionless spelling is only accepted if it cannot denote a
        # different existing file. Check the actual known sibling on disk.
        need(bool(suffix) or not Path(shown).exists(),"ambiguous extensionless linker file")
        expected=Path(want).resolve(strict=True);resolved=Path(candidate).resolve(strict=True)
        need(expected.is_file() and resolved.is_file() and resolved.samefile(expected),"wrong resolved pinned linker file")
    machines=[s.lower() for s in link[1:] if re.match(r"^[-/]machine:",s,re.I)]
    need(len(machines)==1 and machines[0] in ("/machine:arm64","-machine:arm64"),"missing/ambiguous/non-native linker machine switch")
    return {"cc1_triple":triple,"linker_machine":"ARM64","linker_printed_token":shown,"resolved_lld_candidate":candidate,"actual_dry_plan_sha256":sha(raw),"commands":len(commands)}

def run(args,cwd,env,timeout=180):
    return subprocess.run([str(x) for x in args],cwd=cwd,env=env,capture_output=True,timeout=timeout)
def checked(args,cwd,env,label,timeout=180):
    r=run(args,cwd,env,timeout)
    if r.returncode!=0:
        print("FAIL",label,"exit",r.returncode,(r.stdout+r.stderr)[-12000:].decode("utf-8","replace"),flush=True)
        raise RuntimeError(label+" exit "+str(r.returncode))
    return r
def git(*args):
    r=subprocess.run(["git","-C",str(ROOT),*args],capture_output=True,check=True)
    return r.stdout.decode("ascii").strip()
def fresh_env(tmp):
    allowed={s.upper() for s in ALLOWED}
    env={k:v for k,v in os.environ.items() if k.upper() in allowed}
    home=tmp/"home";cache=tmp/"cache";scratch=tmp/"tmp"
    for p in (home,home/"local",home/"roaming",cache,scratch):p.mkdir()
    env.update(HOME=str(home),USERPROFILE=str(home),BLOOD_HOME=str(home),LOCALAPPDATA=str(home/"local"),APPDATA=str(home/"roaming"),TEMP=str(scratch),TMP=str(scratch),TMPDIR=str(scratch),BLOOD_CACHE_DIR=str(cache),BLOOD_OFFLINE="1",BLOOD_NO_VERDICT_CACHE="1",BLOOD_CPU="generic",BLOOD_JOBS="2",LANG="C.UTF-8",LC_ALL="C.UTF-8")
    return env
def env_value(env,name,default=""):
    matches=[v for k,v in env.items() if k.upper()==name.upper()]
    need(len(matches)<=1,"duplicate case-insensitive environment key")
    return matches[0] if matches else default
def product_env(env):
    allowed={s.upper() for s in ("SystemRoot","WINDIR","SystemDrive","ComSpec","ProgramFiles","ProgramFiles(x86)","ProgramW6432","PATHEXT","TEMP","TMP")}
    e={k:v for k,v in env.items() if k.upper() in allowed}
    root=env_value(env,"SystemRoot");need(bool(root),"SystemRoot unavailable")
    e["PATH"]=str(Path(root)/"System32")+os.pathsep+root
    return e
def pin(path,h):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size<=131072 and hashfile(path)==h,"exact source pin mismatch: "+path.name)
def identity():
    for n,h in SOURCE_PINS.items():pin(ROOT/"blood"/n,h)
    for n,h in HELPERS.items():pin(ROOT/"blood/windows"/n,h)
    for n,h in METADATA_PINS.items():
        p=ROOT
        for part in Path(n).parts:
            p=p/part;need(not p.is_symlink(),"linked metadata path")
        pin(p,h)
    head=git("rev-parse","HEAD")
    need(head==os.environ["GITHUB_SHA"] and git("rev-list","--parents","-n","1","HEAD")==head+" "+BASE and git("show","-s","--format=%T","HEAD^")==BASE_TREE,"unexpected exact parent tree/head")
    paths={WORKFLOW,SCRIPT}
    need(set(git("diff","--name-only",BASE,head).splitlines())==paths and set(git("diff","--diff-filter=A","--name-only",BASE,head).splitlines())==paths,"unexpected non-additive proof changes")
    for name in sorted(paths):
        path=ROOT/name;need(path.is_file() and not path.is_symlink(),"missing exact proof path")
        raw=path.read_bytes();blob=hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()
        need(blob==git("rev-parse","HEAD:"+name),"working proof bytes differ from committed Git blob")
    need(git("rev-parse","HEAD:.github/workflows/blood-windows.yml")=="e5f18bb38756f2e885a701adb2f87e9dec154a9c" and git("rev-parse","HEAD:.github/workflows/blood-source-metadata.yml")=="6cbd041e99c7057c3e19717d4b121a1766a65a03","existing proof workflows changed")
def sealed_helpers():
    loaded={}
    for name in ("pe_probe","win_observe","stage_archive"):
        need(name not in sys.modules,"unexpected imported helper");p=ROOT/"blood/windows"/(name+".py")
        raw=p.read_bytes();need(sha(raw)==HELPERS[name+".py"],"helper identity mismatch")
        mod=types.ModuleType(name);mod.__file__=str(p);sys.modules[name]=mod
        exec(compile(raw,str(p),"exec"),mod.__dict__);loaded[name]=mod
    return loaded

def fixture_rows():
    requests=[-2**63,-1,0,1,119,120,121,2147483646,2147483647,2147483648,2**63-1]
    rows=[]
    for base in [-1,0,1,120,2147483647,2147483648]:
        for req in requests:
            want=-1 if not 1<=base<=req<=2147483647 else int(req!=base)
            rows.append(["builder_source_version_status_v1",[base,req],want,"i32"])
    for a in [(1,1,10,1,1,10),(1,1,10,1,1,9),(1,1,10,1,2,10),(1,1,10,2,1,10),(0,0,0,0,0,0),(1,1,2**64-1,1,1,2**64-1)]:
        rows.append(["builder_source_semver_matches_v1",list(a),int(a[:3]==a[3:]),"u64"])
    need(len(rows)==len({(x[0],tuple(x[1])) for x in rows})==72 and vector_hash(rows)==VECTOR_SHA,"exact original fixture oracle mismatch")
    return rows
def vector_hash(rows):return sha(json.dumps(rows,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii"))
def fixture_wire(rows):
    need(vector_hash(rows)==VECTOR_SHA,"unexpected fixture rows")
    b=b"".join(struct.pack("<qq",*r[1]) for r in rows[:66])+b"".join(struct.pack("<6Q",*r[1]) for r in rows[66:])
    need(len(b)==1344,"wrong exact signed/unsigned fixture length")
    return b
def unique_json(raw):
    def uniq(items):
        d={}
        for k,v in items:
            need(k not in d,"duplicate JSON field");d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=uniq,parse_constant=lambda x:(_ for _ in ()).throw(ValueError("nonfinite JSON")))
def caller_meta(raw):
    need(len(raw)<=2048,"unbounded caller metadata")
    v=unique_json(raw)
    expect={"host_machine":ARM,"process_machine":0,"enter_rc":0,"left":1,"code_rows":66,"semver_rows":6,"export_owners_verified":7}
    need(set(v)==set(expect)|{"thread_id"} and all(native_int(v[k],x) for k,x in expect.items()),"wrong actual caller metadata")
    need(type(v["thread_id"]) is int and 0<v["thread_id"]<=0xffffffff,"invalid actual thread witness")
    return v
def admit_numeric(raw,rows):
    need(len(raw)==888 and vector_hash(rows)==VECTOR_SHA,"raw output length or input corpus changed")
    proof=[];got_rows=[];off=0
    for i,(symbol,args,want,typ) in enumerate(rows):
        vals=struct.unpack_from("<iii" if typ=="i32" else "<Qii",raw,off);off+=12 if typ=="i32" else 16
        got,trap,flag=vals
        need(native_int(got,want) and native_int(trap,0) and native_int(flag,0),"native numeric parity/trap failure at vector "+str(i))
        proof.append({"index":i,"symbol":symbol,"args":args,"return_type":typ,"expected":want,"actual":got,"trap_code":trap,"trap_flag":flag})
        got_rows.append([symbol,args,got,typ])
    need(off==len(raw) and len(proof)==72 and vector_hash(got_rows)==VECTOR_SHA,"incomplete actual vector result")
    return {"count":72,"actual_vector_sha256":VECTOR_SHA,"raw_result_sha256":sha(raw),"rows":proof}
def probe_host(work,env):
    out=[]
    program=ROOT/"blood/host_metadata.py"
    for opts,want in [([],120),(["--requested-version-code","121"],121)]:
        r=checked([sys.executable,"-I","-B",program,"--repo",ROOT,*opts],work,env,"host version metadata")
        v=unique_json(r.stdout);expected=dict(desktop_builder="1.1.10",android_builder="1.1.10",matches=True,source_builder_code=120,requested_source_code=want,metadata_only=True)
        need(not r.stderr and v==expected and v["matches"] is True and v["metadata_only"] is True and native_int(v["source_builder_code"],120) and native_int(v["requested_source_code"],want),"host source metadata mismatch")
        out.append({"requested":want,"stdout_sha256":sha(r.stdout),"returncode":r.returncode})
    r=run([sys.executable,"-I","-B",program,"--repo",ROOT,"--requested-version-code","119"],work,env,timeout=20)
    need(type(r.returncode) is int and r.returncode!=0 and not r.stdout,"downgrade was not refused")
    return {"metadata_only":True,"positive":out,"downgrade_refused":True,"downgrade_returncode":r.returncode}
def store_snapshot(root):
    rows=[]
    need(root.is_dir() and not root.is_symlink(),"missing ordinary store")
    for p in sorted(root.rglob("*"),key=lambda x:x.relative_to(root).as_posix()):
        before=p.lstat()
        need(not p.is_symlink() and not (getattr(before,"st_file_attributes",0)&0x400),"nonordinary store path")
        if stat.S_ISDIR(before.st_mode):continue
        need(stat.S_ISREG(before.st_mode),"nonordinary store member")
        rel=p.relative_to(root).as_posix()
        proof=bool(re.match(r"^k2-std/[0-9a-fA-F]+/proofs/",rel))
        digest=hashfile(p);after=p.lstat()
        need((before.st_size,before.st_mtime_ns,before.st_ino)==(after.st_size,after.st_mtime_ns,after.st_ino),"store member changed during hash")
        rows.append([rel,before.st_size,digest,str(before.st_mtime_ns) if proof else None])
    got={"files":len(rows),"bytes":sum(r[1] for r in rows),"proof_times":sum(r[3] is not None for r in rows),"manifest_sha256":sha(canonical(rows))}
    need(got==STORE_EXPECTED,"exact store snapshot mismatch: "+repr(got))
    return got

def admit_seed(result,out,err,digest):
    a=result["architecture"];im=result["image"]
    need(result["actual_image_matches"] is True and result["process_executed"] is True and im["sha256"]==digest==COMPILER_SHA,"actual compiler image not exact")
    need(native_int(im["machine"],X64) and native_int(a["artifact_machine"],X64) and native_int(a["host_machine"],ARM) and type(a["reported_process_machine"]) is int and a["reported_process_machine"] in (0,X64),"wrong seed architecture")
    need(a["route"]=="windows-x64-on-arm64-compatibility" and native_int(result["rc"],0) and not err and out.decode("utf-8").strip()==COMPILER_BANNER,"actual compiler is not pinned x64-on-ARM route")
    return a

def sys_preflight():
    need(sys.platform=="win32" and struct.calcsize("P")==8 and sys.version_info>=(3,12) and not sys.flags.optimize and sys.flags.isolated,"64-bit isolated unoptimized Python 3.12+ required")
    need(os.environ.get("GITHUB_REPOSITORY")=="JukeNews/Castlevania-GoS-Android" and os.environ.get("GITHUB_REF")=="refs/heads/"+BRANCH and os.environ.get("RUNNER_OS")=="Windows" and os.environ.get("RUNNER_ARCH")=="ARM64","wrong branch/Windows ARM host")
    need(re.fullmatch(r"[0-9]+",os.environ.get("GITHUB_RUN_ID","")) is not None,"unbound run identity")
    need(os.environ.get("VSCMD_ARG_TGT_ARCH","").lower()=="arm64" and os.environ.get("VSCMD_ARG_HOST_ARCH","").lower()=="arm64","ARM64 developer environment unavailable")
    tmp=Path(os.environ["RUNNER_TEMP"])
    need(shutil.disk_usage(tmp).free>=2*1024**3,"insufficient free storage")
    return tmp

def sdk_tools():
    libs=("msvcrt.lib","ucrt.lib","vcruntime.lib","legacy_stdio_definitions.lib","kernel32.lib","synchronization.lib","bcrypt.lib","ws2_32.lib")
    vc=env_value(os.environ,"VCToolsInstallDir");sdk=env_value(os.environ,"WindowsSdkDir")
    need(bool(vc and sdk and env_value(os.environ,"WindowsSDKVersion")),"ARM64 SDK metadata missing")
    vr=Path(vc).resolve(strict=True);sr=Path(sdk).resolve(strict=True)
    libdirs=[Path(x.strip('"')).resolve() for x in os.environ.get("LIB","").split(os.pathsep) if x.strip('"')]
    for n in libs:
        need(any(p.name.lower()=="arm64" and (p.is_relative_to(vr) or p.is_relative_to(sr)) and (p/n).is_file() for p in libdirs),"missing ARM64 SDK/CRT library: "+n)
    c=shutil.which("clang.exe");need(bool(c),"preinstalled Clang unavailable")
    clang=Path(c).resolve(strict=True);lld=clang.with_name("lld-link.exe")
    need(lld.is_file(),"matching lld-link unavailable")
    return clang,lld

def exports(path):
    # Read-only PE32+ export census; PE role/section validation precedes this.
    b=path.read_bytes()
    def u(o,n):
        need(0<=o and o+n<=len(b),"truncated export field")
        return int.from_bytes(b[o:o+n],"little")
    pe=u(0x3c,4);o=pe+24;n=u(pe+6,2);sz=u(pe+20,2)
    need(b[pe:pe+4]==b"PE\0\0" and u(o,2)==0x20b and sz>=112,"invalid export PE")
    dirs=u(o+108,4);need(dirs>0 and dirs*8<=sz-112,"export directory missing")
    table=o+sz
    sections=[(u(table+40*i+12,4),u(table+40*i+20,4),u(table+40*i+16,4)) for i in range(n)]
    def at(rva,count):
        matches=[raw+rva-va for va,raw,size in sections if va<=rva and rva-va+count<=size]
        need(len(matches)==1 and matches[0]+count<=len(b),"unbacked export extent")
        return matches[0]
    rva,size=u(o+112,4),u(o+116,4)
    need(rva>0 and 40<=size<=65536,"bounded export directory required")
    p=at(rva,40);nfunc=u(p+20,4);nname=u(p+24,4)
    need(nfunc==nname==7,"unexpected export count")
    funcs=at(u(p+28,4),nfunc*4);names=at(u(p+32,4),nname*4);ords=at(u(p+36,4),nname*2)
    seen=set();out=[]
    for i in range(nname):
        nr=u(names+4*i,4);pos=at(nr,1);end=b.find(b"\0",pos,pos+256)
        need(end>pos and at(nr,end-pos+1)==pos,"bad exported name")
        name=b[pos:end].decode("ascii");idx=u(ords+2*i,2)
        need(idx<nfunc and idx not in seen,"unexpected export alias");seen.add(idx)
        fun=u(funcs+4*idx,4);need(fun>0 and not rva<=fun<rva+size,"forwarded/absent export")
        at(fun,1);out.append(name)
    wanted={"builder_source_version_status_v1","builder_source_semver_matches_v1","blood_thread_enter","blood_thread_leave","blood_last_trap_code","blood_last_trap_msg","blood_cdylib_last_trap"}
    need(len(out)==7 and set(out)==wanted,"unexpected exported ABI")
    return sorted(out)

def actual_main(archive):
    temp=sys_preflight();identity();rows=fixture_rows();wire=fixture_wire(rows)
    h=sealed_helpers();inspect=h["pe_probe"].inspect;query_process=h["pe_probe"].query_process
    observe=h["win_observe"].run_observed;stage=h["stage_archive"].stage
    pre=query_process();need(native_int(pre["host_machine"],ARM),"actual controller host not ARM64")
    clang,lld=sdk_tools()
    need(archive.is_file() and not archive.is_symlink() and archive.stat().st_size==ARCHIVE_SIZE and hashfile(archive)==ARCHIVE_SHA,"missing exact official compiler archive")
    final=temp/"native-arm64-metadata-qualified";need(not final.exists(),"proof output already exists")
    with tempfile.TemporaryDirectory(prefix="builder metadata arm ",dir=temp) as td:
        tmp=Path(td);env=fresh_env(tmp);env["PATH"]=str(clang.parent)+os.pathsep+env["PATH"];env["BLOOD_CC"]=str(clang)
        cver=checked([clang,"--version"],tmp,env,"Clang version");lver=checked([lld,"--version"],tmp,env,"LLD version")
        cv=(cver.stdout+cver.stderr).decode("utf-8","strict").strip();lv=(lver.stdout+lver.stderr).decode("utf-8","strict").strip()
        need(re.search(r"clang version (?:1[6-9]|[2-9][0-9])\.",cv) is not None,"Clang below 16")
        tool={"clang_sha256":hashfile(clang),"clang_version":cv,"lld_sha256":hashfile(lld),"lld_version":lv,
              "sdk_version":env_value(env,"WindowsSDKVersion"),"msvc_version":Path(env_value(env,"VCToolsInstallDir")).name}
        STATUS["stage"]="native-c-preflight";save_status()
        common=[clang,"--target="+TARGET,"-fuse-ld=lld","-fms-runtime-lib=dll","-Wl,/machine:ARM64","-Wl,/NODEFAULTLIB:libcmt"]
        cs=tmp/"preflight.c";cs.write_bytes(b"int main(void){return 0;}\n");ce=tmp/"preflight.exe"
        flags=[*common,cs,"-o",ce]
        dry=checked([*flags,"-###"],tmp,env,"Clang native target plan");raw=dry.stdout+dry.stderr
        print("CLANG_DRY_PLAN",raw.decode("utf-8","strict").replace(str(tmp),"<isolated>")[:65536],flush=True)
        dp=dry_plan(raw,clang,lld);need(hashfile(lld)==tool["lld_sha256"],"lld changed after dry plan")
        checked(flags,tmp,env,"C ARM64 compile/link")
        productenv=product_env(env);ch=hashfile(ce);pure(inspect(ce),ch);ci=direct_imports(ce)
        cr,co,cer=observe(ce,[],tmp,productenv,ARM,ARM,timeout=10);cproof=observed_record(cr,ch,co,cer)
        need(native_int(cproof["rc"],0) and not co and not cer,"actual native C canary failed")
        STATUS["stage"]="source-metadata-host";save_status()
        hostproof=probe_host(tmp,env)
        STATUS["stage"]="official-x64-seed";save_status()
        rt=tmp/"official";stage_info=stage(archive,rt,"0.0.28");need(stage_info["archive_sha256"]==ARCHIVE_SHA and stage_info["proof_files_restored"]==22,"wrong official stage")
        std=rt/"share/blood/std-store";env["BLOOD_STD_STORE"]=str(std);store_snapshot(std)
        seed=rt/"bin/blood.exe";need(hashfile(seed)==COMPILER_SHA and inspect(seed)["machine"]==X64,"wrong x64 seed")
        sr,so,se=observe(seed,["--version"],tmp,env,ARM,X64,timeout=10);seed_arch=admit_seed(sr,so,se,COMPILER_SHA)
        pkg=tmp/"source";pkg.mkdir()
        for n in COMPILE_NAMES:
            b=(ROOT/"blood"/n).read_bytes();need(sha(b)==SOURCE_PINS[n],"source changed during staging");(pkg/n).write_bytes(b)
        need({p.name for p in pkg.iterdir()}==set(COMPILE_NAMES),"unexpected staged source membership")
        STATUS["stage"]="compiler-vm-gates";save_status()
        gates=[]
        for argv,want in [(["check","--offline"],"ok: check"),(["--frozen","check","--offline"],"ok: check"),(["--frozen","test","--engine","vm","--offline"],"ok listed=0 picked=5 executed=5 passed=5 failed=0 skipped=0 refused=0")]:
            r=checked([seed,*argv],pkg,env," ".join(argv),timeout=240);summary=(r.stdout+r.stderr).decode("utf-8","strict").strip()
            print("COMPILER_GATE_OBSERVED",summary.replace(str(tmp),"<isolated>")[:4000],flush=True)
            need(summary==want,"exact compiler gate summary differs")
            gates.append({"args":argv,"summary":summary,"exit_code":r.returncode})
        STATUS["stage"]="native-metadata-exe-and-dll";save_status()
        product=tmp/"product";product.mkdir();smoke=product/"metadata-smoke.exe";dll=product/"builder-metadata-windows-arm64.dll";header=product/"component.h"
        checked([seed,"--frozen","build","--target",TARGET,"--emit","exe","--offline","-o",smoke],pkg,env,"native metadata smoke",timeout=300)
        sh=hashfile(smoke);si=inspect(smoke);pure(si,sh);simports=direct_imports(smoke)
        ps,po,perr=observe(smoke,[],product,productenv,ARM,ARM,timeout=20);sproof=observed_record(ps,sh,po,perr)
        need(native_int(sproof["rc"],0) and not perr and po in (b"Source metadata preflight only.\n",b"Source metadata preflight only.\r\n"),"native metadata smoke output differs")
        checked([seed,"--frozen","build","--target",TARGET,"--emit","cdylib","--emit-header",header,"--offline","-o",dll],pkg,env,"native metadata DLL",timeout=300)
        dh=hashfile(dll);di=inspect(dll);pure(di,dh,True);imps=direct_imports(dll);exps=exports(dll);hh=hashfile(header)
        STATUS["stage"]="typed-native-C-caller";save_status()
        caller_src=product/"metadata-caller.c";caller_src.write_bytes(C_CALLER.encode("utf-8"));cs_sha=hashfile(caller_src)
        caller=product/"metadata-caller.exe"
        flags=[*common,"-std=c11","-O2","-Wall","-Wextra","-Werror","-I"+str(product),caller_src,"-o",caller]
        dry2=checked([*flags,"-###"],product,env,"native metadata caller plan");raw2=dry2.stdout+dry2.stderr
        print("CALLER_DRY_PLAN",raw2.decode("utf-8","strict").replace(str(tmp),"<isolated>")[:65536],flush=True)
        dp2=dry_plan(raw2,clang,lld);need(hashfile(lld)==tool["lld_sha256"],"lld changed after caller dry plan")
        checked(flags,product,env,"native caller with generated header typed ABI",timeout=180)
        csha=hashfile(caller);caller_pe=inspect(caller);pure(caller_pe,csha);caller_imports=direct_imports(caller)
        fixture=product/"metadata-fixtures.bin";fixture.write_bytes(wire);fw=hashfile(fixture)
        res=product/"metadata-results.bin";module=product/"loaded-module-path.txt";need(not res.exists() and not module.exists(),"unexpected proof output already exists")
        STATUS["stage"]="72-native-DLL-vectors";save_status()
        obs,stdout,stderr=observe(caller,[],product,productenv,ARM,ARM,timeout=90);actual=observed_record(obs,csha,stdout,stderr)
        need(native_int(actual["rc"],0) and not stderr,"actual native typed caller failed")
        cm=caller_meta(stdout)
        need(res.is_file() and not res.is_symlink() and res.stat().st_size==888 and module.is_file() and not module.is_symlink() and 0<module.stat().st_size<98304,"unexpected actual proof file")
        emitted=module.read_bytes().decode("utf-8","strict")
        need(Path(emitted).is_absolute() and Path(emitted).resolve(strict=True).samefile(dll),"actual loaded module path mismatch")
        observed=admit_numeric(res.read_bytes(),rows)
        need(hashfile(fixture)==fw and fixture.read_bytes()==wire and hashfile(dll)==dh and hashfile(caller)==csha and hashfile(header)==hh and hashfile(caller_src)==cs_sha,"proof inputs/image changed")
        for n in COMPILE_NAMES:need(hashfile(pkg/n)==SOURCE_PINS[n],"staged source changed")
        identity();store_snapshot(std);need(archive.stat().st_size==ARCHIVE_SIZE and hashfile(archive)==ARCHIVE_SHA,"archive changed")
        need(hashfile(seed)==COMPILER_SHA and hashfile(clang)==tool["clang_sha256"] and hashfile(lld)==tool["lld_sha256"],"compiler/tool bytes changed")
        for n,hsh in NOTICES.items():need(hashfile(rt/n)==hsh,"official compiler notice changed")
        def trim_plan(p):return {k:p[k] for k in ("cc1_triple","linker_machine","actual_dry_plan_sha256","commands")}
        receipt={"scope":"original builder source metadata numeric parity only; no app or game",
          "head":git("rev-parse","HEAD"),"tree":git("show","-s","--format=%T","HEAD"),"base":BASE,"base_tree":BASE_TREE,"run_id":os.environ["GITHUB_RUN_ID"],
          "source_sha256":SOURCE_PINS,"helpers_sha256":HELPERS,"metadata_source_sha256":METADATA_PINS,"controller_host":pre["host_machine"],"controller_process_machine":pre["reported_process_machine"],
          "target":TARGET,"archive_sha256":ARCHIVE_SHA,"seed_sha256":COMPILER_SHA,"seed_banner":COMPILER_BANNER,"seed_architecture":seed_arch,"store":STORE_EXPECTED,
          "toolchain":tool,"dry_plans":{"canary":trim_plan(dp),"caller":trim_plan(dp2)},"host_metadata":hostproof,"compiler_gates":gates,"vm_suites_passed":5,
          "native_C_canary":cproof,"native_C_imports":ci,"native_EXE_smoke":sproof,"native_EXE_smoke_raw_hex":po.hex(),"native_EXE_smoke_pe":si,"native_EXE_smoke_imports":simports,
          "native_DLL_pe":di,"native_DLL_imports":imps,"native_DLL_exports":exps,"generated_header_sha256":hh,
          "typed_C_caller_source_sha256":cs_sha,"typed_C_caller_pe":caller_pe,"native_caller_imports":caller_imports,"actual_caller":actual,"actual_caller_metadata":cm,
          "actual_loaded_DLL":{"exact_sibling_and_samefile":True,"sha256":dh,"all_export_owners_verified":7},
          "fixture_wire_sha256":fw,"fixture_corpus_sha256":VECTOR_SHA,"native_numeric":observed,
          "native_arm64_metadata_component_verified":True,"native_compiler":False,"full_app":False,"game_data_read":False,"package_built":False,"android_runtime_tested":False}
    final.mkdir();(final/"proof-receipt.json").write_bytes(canonical(receipt))
    STATUS.update(stage="complete",native_arm64_metadata_component_verified=True,actual_cases=72,dll_sha256=dh,caller_sha256=csha,vector_sha256=VECTOR_SHA);save_status()
    print("QUALIFIED_NATIVE_ARM64_BUILDER_METADATA",json.dumps(STATUS,sort_keys=True),flush=True)
STATUS={"stage":"entry","native_arm64_metadata_component_verified":False}
def save_status():
    if sys.platform=="win32" and "RUNNER_TEMP" in os.environ:
        (Path(os.environ["RUNNER_TEMP"])/"native-arm64-metadata-diagnostic.json").write_bytes(canonical(STATUS))
def main():
    p=argparse.ArgumentParser();p.add_argument("--archive",required=True,type=Path);a=p.parse_args()
    try:actual_main(a.archive.resolve(strict=True))
    except Exception as e:
        msg=str(e)
        for k in ("RUNNER_TEMP","GITHUB_WORKSPACE","USERPROFILE"):
            if os.environ.get(k):msg=msg.replace(os.environ[k],"<isolated>")
        STATUS.update(native_arm64_metadata_component_verified=False,error_type=type(e).__name__,error=msg[:1600]);save_status();raise
if __name__=="__main__":main()
