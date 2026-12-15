#include "research_api.h"
int start(void) { return secpol_resmgr_attach(0,0,0,"/dev/sensor",_FTYPE_ANY,_RESMGR_FLAG_AFTER,0,0,0,0); }
