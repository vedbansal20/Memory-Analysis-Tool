#include "pin.H"
#include <iostream>
#include <fstream>
#include <map>
using namespace LEVEL_PINCLIENT;
using namespace LEVEL_BASE;
std::ofstream TraceFile;

PIN_LOCK registryLock;
static TLS_KEY tls_key;
typedef VOID (*FREE_PTR)(VOID*);
FREE_PTR orgFree = NULL;

struct ThreadData {
    size_t pendingSize;
    ADDRINT pendingIp;
    ADDRINT pendingOldAddr;
};

struct AllocData {
    size_t size;
    ADDRINT ip;
    bool isActive;
};

std::map<ADDRINT, AllocData> allocRegistry;

// --- Helper Functions ---

ThreadData* get_tls(THREADID tid) {
    return static_cast<ThreadData*>(PIN_GetThreadData(tls_key, tid));
}

// --- Callbacks ---


VOID BeforeMalloc(THREADID tid, ADDRINT ip, size_t size) {
    ThreadData* tdata = get_tls(tid);
    tdata->pendingSize = size;
    tdata->pendingIp = ip;
}

VOID AfterMalloc(THREADID tid, ADDRINT retAddr) {
    if (retAddr == 0) return;
    PIN_GetLock(&registryLock, tid + 1);
    
    allocRegistry[retAddr] = {get_tls(tid)->pendingSize, get_tls(tid)->pendingIp, true};
    TraceFile << "M," << std::hex << retAddr << "," << std::dec << get_tls(tid)->pendingSize << "," << std::hex << get_tls(tid)->pendingIp << "\n";
    
    PIN_ReleaseLock(&registryLock);
}
VOID BeforeFree(THREADID tid, ADDRINT ip, ADDRINT addr) {
    if (addr == 0) return;
    PIN_GetLock(&registryLock, tid + 1);
    
    auto it = allocRegistry.find(addr);
    if (it != allocRegistry.end()) {
        if (it->second.isActive) {
            //good free 
            it->second.isActive = false; 
            TraceFile << "F," << std::hex << addr << ",0," << std::hex << ip << "\n";
        } else {
            //double free
            TraceFile << "E,DF," << std::hex << addr << ",0," << std::hex << ip << "\n";
        }
    } else {
        //free of unallocated memory
        TraceFile << "E,IF," << std::hex << addr << ",0," << std::hex << ip << "\n";
    }
    
    PIN_ReleaseLock(&registryLock);
}

VOID BeforeRealloc(THREADID tid, ADDRINT ip, ADDRINT oldAddr, size_t newSize) {
    ThreadData* tdata = get_tls(tid);
    tdata->pendingOldAddr = oldAddr;
    tdata->pendingSize = newSize;
    tdata->pendingIp = ip;
}

VOID AfterRealloc(THREADID tid, ADDRINT newAddr) {
    if (newAddr == 0) return;
    ThreadData* tdata = get_tls(tid);
    PIN_GetLock(&registryLock, tid + 1);
    
    // Case 1: inplace  
    if (tdata->pendingOldAddr == newAddr) {
        allocRegistry[newAddr].size = tdata->pendingSize;
        TraceFile << "RI," << std::hex << newAddr << "," << std::dec << tdata->pendingSize << "," << std::hex << tdata->pendingIp << "\n";
    } 
    // Case 2: Relocation
    else {
        // Free the old record if it existed
        if (tdata->pendingOldAddr != 0) {
            auto it = allocRegistry.find(tdata->pendingOldAddr);
            if (it != allocRegistry.end()) it->second.isActive = false;
        }
        // Create the new record
        allocRegistry[newAddr] = {tdata->pendingSize, tdata->pendingIp, true};
        TraceFile << "RR," << std::hex << tdata->pendingOldAddr << "," << std::hex << newAddr << "," 
                  << std::dec << tdata->pendingSize << "," << std::hex << tdata->pendingIp << "\n";
    }
    
    PIN_ReleaseLock(&registryLock);
}

// --- Instrumentation ---

VOID ImageLoad(IMG img, VOID *v) {
    RTN rtnMalloc = RTN_FindByName(img, "malloc");
    if (RTN_Valid(rtnMalloc)) {
        RTN_Open(rtnMalloc);
        RTN_InsertCall(rtnMalloc, IPOINT_BEFORE, (AFUNPTR)BeforeMalloc, IARG_THREAD_ID, IARG_RETURN_IP, IARG_FUNCARG_ENTRYPOINT_VALUE, 0, IARG_END);
        RTN_InsertCall(rtnMalloc, IPOINT_AFTER, (AFUNPTR)AfterMalloc, IARG_THREAD_ID, IARG_FUNCRET_EXITPOINT_VALUE, IARG_END);
        RTN_Close(rtnMalloc);
    }

    RTN rtnFree = RTN_FindByName(img, "free");
    if (RTN_Valid(rtnFree)) {
        RTN_Open(rtnFree);
        RTN_InsertCall(rtnFree, IPOINT_BEFORE, (AFUNPTR)BeforeFree, IARG_THREAD_ID, IARG_RETURN_IP, IARG_FUNCARG_ENTRYPOINT_VALUE, 0, IARG_END);
        RTN_Close(rtnFree);
    }
    
    
    RTN rtnRealloc = RTN_FindByName(img, "realloc");
    if (RTN_Valid(rtnRealloc)) {
        RTN_Open(rtnRealloc);
        RTN_InsertCall(rtnRealloc, IPOINT_BEFORE, (AFUNPTR)BeforeRealloc, IARG_THREAD_ID, IARG_RETURN_IP, IARG_FUNCARG_ENTRYPOINT_VALUE, 0, IARG_FUNCARG_ENTRYPOINT_VALUE, 1, IARG_END);
        RTN_InsertCall(rtnRealloc, IPOINT_AFTER, (AFUNPTR)AfterRealloc, IARG_THREAD_ID, IARG_FUNCRET_EXITPOINT_VALUE, IARG_END);
        RTN_Close(rtnRealloc);
    }
}

VOID ThreadStart(THREADID tid, CONTEXT *ctxt, INT32 flags, VOID *v) {
    PIN_SetThreadData(tls_key, new ThreadData, tid);
}

VOID Fini(INT32 code, VOID *v) {
    TraceFile << "# FINISHED LOG\n";
    TraceFile.close();
}

int main(int argc, char *argv[]) {
    PIN_InitSymbols();
    if (PIN_Init(argc, argv)) return -1;

    tls_key = PIN_CreateThreadDataKey(NULL);
    PIN_InitLock(&registryLock);
    TraceFile.open("memory_trace.csv");
    TraceFile << "Type,Addr1,Addr2_Size,IP\n";

    PIN_AddThreadStartFunction(ThreadStart, 0);
    IMG_AddInstrumentFunction(ImageLoad, 0);
    PIN_AddFiniFunction(Fini, 0);

    PIN_StartProgram();
    return 0;
}