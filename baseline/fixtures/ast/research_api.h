/* HOST TEST DECLARATIONS ONLY. Values are synthetic, not QNX ABI. */
#define _FTYPE_ANY 17
#define _RESMGR_FLAG_BEFORE 32
#define _RESMGR_FLAG_AFTER 64
int resmgr_attach(void*,void*,const char*,int,unsigned,void*,void*,void*);
int secpol_resmgr_attach(void*,void*,void*,const char*,int,unsigned,void*,void*,void*,void*);
int open(const char*,int,...);
