#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <sys/stat.h>
#include <unistd.h>
#include "../src/user/provenance.h"
#include "../src/user/provenance.c"

static char *load(const char *path) {
    FILE *f = fopen(path, "rb");
    assert(f);
    assert(fseek(f, 0, SEEK_END) == 0);
    long n = ftell(f);
    assert(n >= 0);
    rewind(f);
    char *s = calloc((size_t)n + 1, 1);
    assert(s && fread(s, 1, (size_t)n, f) == (size_t)n);
    assert(fclose(f) == 0);
    struct stat st;
    assert(stat(path, &st) == 0 && (st.st_mode & 077) == 0);
    return s;
}
int main(void) {
    char dir[] = "/tmp/ephim_export_semantics_XXXXXX";
    assert(mkdtemp(dir));
    char dot[256], json[256], md[256], md2[256];
    snprintf(dot, sizeof(dot), "%s/graph.dot", dir);
    snprintf(json, sizeof(json), "%s/graph.json", dir);
    snprintf(md, sizeof(md), "%s/timeline.md", dir);
    snprintf(md2, sizeof(md2), "%s/timeline2.md", dir);
    mode_t oldmask = umask(0);
    assert(prov_engine_init() == 0);
    struct event e = {.type=EVENT_MEMFD_COMPLETED,.pid=100,.start_time_ns=1000,.timestamp_ns=1100,.object_token=7,.fd=3,.op_type=2,.inode_no=42,.dev_id=1,.name="fixture"};
    prov_engine_process_event(&e);
    e.type=EVENT_MEMFD_WRITE; e.timestamp_ns=1200; e.entry_ts_ns=0; e.ret_val=17;
    prov_engine_process_event(&e);
    e.type=EVENT_MEMFD_EXEC_ATTEMPT; e.timestamp_ns=1300;
    snprintf(e.name,sizeof(e.name),"/proc/self/fd/3");
    prov_engine_process_event(&e);
    assert(prov_engine_get_error() == 0);
    assert(prov_engine_export_dot(dot) == 0);
    assert(prov_engine_export_json(json) == 0);
    assert(prov_engine_export_timeline(md,0,7) == 0);
    assert(prov_engine_export_timeline(md2,0,7) == 0);
    umask(oldmask);
    char *d=load(dot), *j=load(json), *m=load(md), *m2=load(md2);
    assert(strstr(d,"requested_bytes=17"));
    assert(strstr(d,"DESTRUCTION NOT OBSERVED"));
    assert(strstr(d,"EXIT NOT OBSERVED"));
    assert(strstr(j,"\"bytes\": 17"));
    assert(strstr(j,"requested_not_confirmed"));
    assert(strstr(j,"observations_not_current_state"));
    assert(strstr(m,"exec_attempt()"));
    assert(!strstr(m,"execveat()"));
    assert(strstr(m,"Requested bytes: 17"));
    assert(strstr(m,"not a complete raw event log"));
    assert(strcmp(m,m2)==0);
    free(d); free(j); free(m); free(m2);
    prov_engine_destroy();
    unlink(dot); unlink(json); unlink(md); unlink(md2); rmdir(dir);
    puts("PASS: truthful export semantics, private modes, deterministic timeline");
    return 0;
}
