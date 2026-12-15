#include "research_api.h"
#define DEVICE "/dev/" "sensor"
#define ORDER _RESMGR_FLAG_BEFORE
int start(void) { return resmgr_attach(0,0,DEVICE,_FTYPE_ANY,ORDER,0,0,0); }
