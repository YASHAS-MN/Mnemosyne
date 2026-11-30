#include <stdio.h>
#include <assert.h>
#include <string.h>
#include "provenance.h"
#include "evidence_io.h"

/* Disposable fixture; legacy opt-in in the test only. No claim of capture completeness. */
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    struct evidence_writer w;
    assert(evidence_writer_init(&w, argv[1], EVIDENCE_MODE_DEFERRED, 0, 0, 1024*1024) == 0);
    struct event e = {.type=EVENT_MEMFD_COMPLETED,.pid=10,.start_time_ns=100,
                      .timestamp_ns=1000,.object_token=7,.op_type=2,.fd=3,
                      .inode_no=42,.dev_id=1,.name="fixture_memfd"};
    assert(evidence_writer_write(&w,&e,0)==0); /* seq 0 */
    e.type=EVENT_MEMFD_WRITE; e.ret_val=17; e.timestamp_ns=1100;
    assert(evidence_writer_write(&w,&e,0)==0);
    e.type=EVENT_MEMFD_EXEC_ATTEMPT; e.timestamp_ns=1200;
    assert(evidence_writer_write(&w,&e,0)==0);
    e.type=EVENT_MEMFD_EXEC_SUCCESS; e.timestamp_ns=1300;
    assert(evidence_writer_write(&w,&e,0)==0);
    e.type=EVENT_MEMFD_DESTROYED; e.timestamp_ns=1400;
    assert(evidence_writer_write(&w,&e,0)==0);
    e=(struct event){.type=EVENT_PROCESS_EXIT,.pid=10,.start_time_ns=100,.reserved=1,.timestamp_ns=1500};
    assert(evidence_writer_write(&w,&e,0)==0);
    e=(struct event){.type=EVENT_PROCESS_EXEC,.pid=20,.start_time_ns=200,.timestamp_ns=1600,
        .flags=VFS_IDENTITY_INODE_VALID|VFS_IDENTITY_DEV_VALID,.inode_no=55,.dev_id=1,.mnt_ns_id=99,.path="/tmp/fixture"};
    assert(evidence_writer_write(&w,&e,0)==0);
    e.type=EVENT_VFS_UNLINK_COMPLETED; e.pid=30; e.start_time_ns=300; e.timestamp_ns=1700; e.ret_val=0;
    assert(evidence_writer_write(&w,&e,0)==0);
    e=(struct event){.type=EVENT_MEMFD_EXEC_ATTEMPT,.pid=40,.start_time_ns=400,.timestamp_ns=1800,.object_token=8};
    assert(evidence_writer_write(&w,&e,0)==0);
    assert(evidence_writer_close(&w)==0);
    return 0;
}
