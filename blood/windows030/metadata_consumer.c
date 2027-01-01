#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "component.h"
#if defined(NEGATIVE_STATUS) && defined(NEGATIVE_SEMVER)
#error "Choose one consumer-only negative oracle"
#endif
typedef int32_t (*status_fn)(int64_t,int64_t);
typedef uint64_t (*match_fn)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
typedef int32_t (*enter_fn)(void);
typedef void (*leave_fn)(void);
typedef int32_t (*trap_fn)(void);
#define VERIFY_PROTO(sym,type) _Static_assert(_Generic(&(sym),type:1,default:0),"header prototype mismatch: " #sym)
VERIFY_PROTO(builder_source_version_status_v1,status_fn);
VERIFY_PROTO(builder_source_semver_matches_v1,match_fn);
VERIFY_PROTO(blood_thread_enter,enter_fn);
VERIFY_PROTO(blood_thread_leave,leave_fn);
VERIFY_PROTO(blood_last_trap_code,trap_fn);
VERIFY_PROTO(blood_cdylib_last_trap,trap_fn);
static int same_file(const wchar_t *left,const wchar_t *right) {
 HANDLE a=CreateFileW(left,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
 HANDLE b=CreateFileW(right,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
 BY_HANDLE_FILE_INFORMATION ia={0},ib={0};int result=0;
 if(a!=INVALID_HANDLE_VALUE && b!=INVALID_HANDLE_VALUE && GetFileInformationByHandle(a,&ia) && GetFileInformationByHandle(b,&ib)) {
  result=(ia.nFileIndexHigh!=0 || ia.nFileIndexLow!=0) && ia.dwVolumeSerialNumber==ib.dwVolumeSerialNumber && ia.nFileIndexHigh==ib.nFileIndexHigh && ia.nFileIndexLow==ib.nFileIndexLow;
 }
 if(a!=INVALID_HANDLE_VALUE)CloseHandle(a);
 if(b!=INVALID_HANDLE_VALUE)CloseHandle(b);
 return result;
}
#define BIND(dst,symbol) do { \
 FARPROC raw=GetProcAddress(module,#symbol); \
 _Static_assert(sizeof(dst)==sizeof(raw),"incompatible function pointer ABI"); \
 if(!raw){fputs("metadata C consumer: missing public symbol\n",stderr);return 2;} \
 memcpy(&(dst),&raw,sizeof(dst)); \
} while(0)
int wmain(int argc,wchar_t **argv) {
 if(argc!=2){fputs("metadata C consumer: expected exact local DLL\n",stderr);return 2;}
 HMODULE module=LoadLibraryExW(argv[1],NULL,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);
 if(!module){fputs("metadata C consumer: DLL load failed\n",stderr);return 2;}
 wchar_t loaded[32768];DWORD n=GetModuleFileNameW(module,loaded,32768u);
 if(!n || n>=32768u || !same_file(argv[1],loaded)){fputs("metadata C consumer: loaded file identity differs\n",stderr);return 2;}
 status_fn status=NULL;match_fn matches=NULL;enter_fn enter=NULL;leave_fn leave=NULL;trap_fn trap=NULL,cdylib_trap=NULL;
 BIND(status,builder_source_version_status_v1);BIND(matches,builder_source_semver_matches_v1);BIND(enter,blood_thread_enter);BIND(leave,blood_thread_leave);BIND(trap,blood_last_trap_code);BIND(cdylib_trap,blood_cdylib_last_trap);
 if(enter()!=0){fputs("metadata C consumer: thread entry refused\n",stderr);return 2;}
 static const int64_t bases[]={-1,0,1,120,INT32_MAX,INT64_C(2147483648)};
 static const int64_t reqs[]={INT64_MIN,-1,0,1,119,120,121,INT64_C(2147483646),INT32_MAX,INT64_C(2147483648),INT64_MAX};
 static const uint64_t versions[][6]={{1,1,10,1,1,10},{1,1,10,1,1,9},{1,1,10,1,2,10},{1,1,10,2,1,10},{0,0,0,0,0,0},{1,1,UINT64_MAX,1,1,UINT64_MAX}};
 unsigned signed_count=0,unsigned_count=0;int result=0;
 for(size_t i=0;i<sizeof(bases)/sizeof(bases[0]);++i){for(size_t j=0;j<sizeof(reqs)/sizeof(reqs[0]);++j){
  int64_t b=bases[i],r=reqs[j];int32_t want=(b>=1 && b<=r && r<=INT32_MAX)?(int32_t)(r!=b):-1;
#ifdef NEGATIVE_STATUS
  if(b==120 && r==120)want=1;
#endif
  int32_t got=status(b,r);int32_t code=trap();int32_t dll_code=cdylib_trap();
  if(code!=0 || dll_code!=0){fputs("metadata C consumer: signed trap\n",stderr);result=3;goto finish;}
  if(got!=want){fputs("metadata C consumer: signed fixture mismatch\n",stderr);result=4;goto finish;}++signed_count;
 }}
 for(size_t i=0;i<sizeof(versions)/sizeof(versions[0]);++i){const uint64_t *v=versions[i];uint64_t want=(v[0]==v[3] && v[1]==v[4] && v[2]==v[5])?UINT64_C(1):UINT64_C(0);
#ifdef NEGATIVE_SEMVER
  if(i==0)want=0;
#endif
  uint64_t got=matches(v[0],v[1],v[2],v[3],v[4],v[5]);int32_t code=trap();int32_t dll_code=cdylib_trap();
  if(code!=0 || dll_code!=0){fputs("metadata C consumer: unsigned trap\n",stderr);result=3;goto finish;}
  if(got!=want){fputs("metadata C consumer: unsigned fixture mismatch\n",stderr);result=5;goto finish;}++unsigned_count;
 }
 if(signed_count!=66 || unsigned_count!=6){fputs("metadata C consumer: incomplete fixture count\n",stderr);result=6;goto finish;}
finish:
 leave(); /* process-lifetime runtime; no hot unload */
 if(result==0)puts("Metadata C11 consumer: 72 checked calls (66 signed, 6 unsigned)");
 return result;
}
