// Issue 113 root-cause tracing. Debug builds only, never ship this.
// Copied into support/ebpf/ by tools/issue113-rootcause/instrument/apply.py.
//
// Generation stamp: every probe-path prepare_trace() takes a new per-CPU
// generation number right before it resets the record, and stamps it, with
// the owner's pid_tgid, ctx stack pointer, origin, attach IP and time, into
// t113_cur[cpu], the shadow owner of per_cpu_records_kp on this CPU. The
// unwind also remembers its own generation in a task-private slot of t113_own
// (ARRAY indexed by tid and ctx kind, checked against pid_tgid and ctx->sp).
// The ctx sp separates a uprobe (user sp) from a kprobe in the same task
// (kernel sp).
//
// Check: send_trace() compares the remembered generation with t113_cur[cpu].
// A mismatch means another prepare_trace() was entered on this CPU while this
// unwind was in flight: a takeover.
//
// Low perturbation: the prepare side only does lock-free ARRAY/PERCPU_ARRAY
// accesses, so it adds no preemption point (no spinlock, no preempt_enable)
// to the unwind. One event per send is written to the t113_rb ring buffer
// (BPF_RB_NO_WAKEUP, no irq_work) at the very end of the unwind; it carries
// the sender's prepare time, so every SEND event also describes its PREP.
// Times are bpf_ktime_get_ns() and line up with bpftrace's nsecs.
//
// SENDs are logged on T113_CPU (where the reproducer is pinned); takeover and
// tid-mismatch SENDs are logged on every CPU.
#pragma once

#ifndef T113_CPU
  #define T113_CPU 13
#endif
#define T113_ORIGIN_SAMPLING 1
#define T113_OWN_SLOTS       (1 << 17)

enum {
  T113_EV_SEND = 2,
};

enum {
  T113_F_TAKEOVER      = 1,  // record generation != the sender's own generation
  T113_F_NO_OWN        = 2,  // own slot does not belong to (pid_tgid, sp)
  T113_F_TID_MISMATCH  = 4,  // record tid != sender tid
  T113_F_PREV_INFLIGHT = 8,  // the sender's prepare found the previous owner not sent yet
  T113_F_MIGRATED      = 16, // own slot was stamped on another CPU
};

enum {
  T113_C_PREP = 0,
  T113_C_SEND,
  T113_C_TAKEOVER,
  T113_C_TAKEOVER_TID_MISMATCH,
  T113_C_NO_OWN,
  T113_C_PREV_INFLIGHT,
  T113_C_MIGRATED,
  T113_C_RB_FULL,
  T113_C_MAX = 16,
};

typedef struct T113Cur {
  u64 gen;
  u64 pid_tgid;
  u64 sp;
  u64 ip;
  u64 ts;
  u16 origin;
  u8 user_ctx;
  u8 sent;
  u32 pad;
} T113Cur;

typedef struct T113Own {
  u64 pid_tgid;
  u64 sp;
  u64 gen;
  u64 ts;
  u64 prev_gen;      // generation on this CPU before our prepare
  u64 prev_pid_tgid; // owner before our prepare
  u64 prev_ts;
  u32 cpu;
  u16 origin;
  u8 prev_inflight;
  u8 pad;
} T113Own;

typedef struct T113Event {
  u64 ts;         // send time, bpf_ktime_get_ns()
  u64 prep_ts;    // this unwind's prepare time
  u64 gen_mine;   // generation this unwind got at its prepare
  u64 gen_cur;    // generation on this CPU at send
  u64 cur_ts;     // prepare time of the current owner per t113_cur
  u64 cur_ip;     // attach IP of the current owner
  u64 sp;         // ctx->sp of the sender
  u64 ip;         // ctx->ip of the sender (user address for uprobes)
  u64 rec_ktime;  // trace->ktime in the record (CLOCK_BOOTTIME), joins with the Go log
  u64 prev_ts;    // prepare time of the owner this unwind replaced
  u32 kind;
  u32 cpu;
  u32 pid;
  u32 tid;
  u32 cur_tid;    // tid of the current owner per t113_cur
  u32 prev_tid;   // tid of the owner this unwind replaced at its prepare
  u32 rec_pid;
  u32 rec_tid;
  u16 my_origin;  // origin stamped at this unwind's prepare
  u16 cur_origin; // origin of the current owner
  u16 rec_origin; // origin in the record header
  u16 ctx_end;
  u16 kern_end;
  u16 frame_end;
  u16 golang_end;
  u16 thread_end;
  u16 var_end;
  u16 num_frames;
  u8 user_ctx;
  u8 cur_user_ctx;
  u8 flags;
  u8 pad[3];
} T113Event;

struct t113_cur_t {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, u32);
  __type(value, T113Cur);
  __uint(max_entries, 1);
};
struct t113_own_t {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, u32);
  __type(value, T113Own);
  __uint(max_entries, T113_OWN_SLOTS);
};
struct t113_ctr_t {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __type(key, u32);
  __type(value, u64);
  __uint(max_entries, T113_C_MAX);
};
struct t113_rb_t {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 25);
};

extern struct t113_cur_t t113_cur;
extern struct t113_own_t t113_own;
extern struct t113_ctr_t t113_ctr;
extern struct t113_rb_t t113_rb;

#if defined(__x86_64__)
  #define T113_SP(ctx) ((ctx)->sp)
  #define T113_IP(ctx) ((ctx)->ip)
#else
  #define T113_SP(ctx) ((ctx)->sp)
  #define T113_IP(ctx) ((ctx)->pc)
#endif

static inline EBPF_INLINE void t113_inc(u32 idx)
{
  u64 *c = bpf_map_lookup_elem(&t113_ctr, &idx);
  if (c)
    *c += 1;
}

static inline EBPF_INLINE u8 t113_user_ctx(const struct pt_regs *ctx)
{
#if defined(__x86_64__)
  return (ctx->cs & 3) == 3;
#else
  return 0;
#endif
}

static inline EBPF_INLINE u32 t113_slot(u64 pid_tgid, u8 user_ctx)
{
  return (((u32)pid_tgid << 1) | user_ctx) & (T113_OWN_SLOTS - 1);
}

// Called by prepare_trace() right before the record is reset.
static inline EBPF_INLINE void t113_on_prepare(const struct pt_regs *ctx, u16 origin)
{
  if (!ctx || origin == T113_ORIGIN_SAMPLING)
    return;
  u32 zero     = 0;
  u64 pid_tgid = bpf_get_current_pid_tgid();
  u64 now      = bpf_ktime_get_ns();
  u8 user      = t113_user_ctx(ctx);
  T113Cur *cur = bpf_map_lookup_elem(&t113_cur, &zero);
  if (!cur)
    return;
  u32 slot     = t113_slot(pid_tgid, user);
  T113Own *own = bpf_map_lookup_elem(&t113_own, &slot);
  if (!own)
    return;

  u8 inflight = cur->pid_tgid != 0 && !cur->sent;
  if (inflight)
    t113_inc(T113_C_PREV_INFLIGHT);
  own->prev_gen      = cur->gen;
  own->prev_pid_tgid = cur->pid_tgid;
  own->prev_ts       = cur->ts;
  own->prev_inflight = inflight;

  u64 gen       = cur->gen + 1;
  cur->gen      = gen;
  cur->pid_tgid = pid_tgid;
  cur->sp       = T113_SP(ctx);
  cur->ip       = T113_IP(ctx);
  cur->ts       = now;
  cur->origin   = origin;
  cur->user_ctx = user;
  cur->sent     = 0;

  own->pid_tgid = pid_tgid;
  own->sp       = T113_SP(ctx);
  own->gen      = gen;
  own->ts       = now;
  own->cpu      = bpf_get_smp_processor_id();
  own->origin   = origin;
  t113_inc(T113_C_PREP);
}

// Called by send_trace() before the record is copied to the ring buffer.
static inline EBPF_INLINE void t113_on_send(const struct pt_regs *ctx, const Trace *trace)
{
  if (!ctx || trace->origin == T113_ORIGIN_SAMPLING)
    return;
  u32 zero     = 0;
  u64 pid_tgid = bpf_get_current_pid_tgid();
  u64 now      = bpf_ktime_get_ns();
  u32 cpu      = bpf_get_smp_processor_id();
  u8 user      = t113_user_ctx(ctx);
  T113Cur *cur = bpf_map_lookup_elem(&t113_cur, &zero);
  if (!cur)
    return;
  u32 slot     = t113_slot(pid_tgid, user);
  T113Own *own = bpf_map_lookup_elem(&t113_own, &slot);
  if (!own)
    return;

  T113Event ev    = {};
  ev.kind         = T113_EV_SEND;
  ev.ts           = now;
  ev.cpu          = cpu;
  ev.pid          = pid_tgid >> 32;
  ev.tid          = (u32)pid_tgid;
  ev.sp           = T113_SP(ctx);
  ev.ip           = T113_IP(ctx);
  ev.user_ctx     = user;
  ev.gen_cur      = cur->gen;
  ev.cur_ts       = cur->ts;
  ev.cur_ip       = cur->ip;
  ev.cur_tid      = (u32)cur->pid_tgid;
  ev.cur_origin   = cur->origin;
  ev.cur_user_ctx = cur->user_ctx;
  ev.rec_pid      = trace->pid;
  ev.rec_tid      = trace->tid;
  ev.rec_origin   = trace->origin;
  ev.rec_ktime    = trace->ktime;
  ev.ctx_end      = trace->context_value_end;
  ev.kern_end     = trace->kernel_frame_end;
  ev.frame_end    = trace->frame_data_end;
  ev.golang_end   = trace->golang_label_end;
  ev.thread_end   = trace->thread_label_end;
  ev.var_end      = trace->variable_data_end;
  ev.num_frames   = trace->num_frames;

  if (own->pid_tgid == pid_tgid && own->sp == T113_SP(ctx) && own->gen != 0) {
    ev.gen_mine  = own->gen;
    ev.prep_ts   = own->ts;
    ev.my_origin = own->origin;
    ev.prev_tid  = (u32)own->prev_pid_tgid;
    ev.prev_ts   = own->prev_ts;
    if (own->prev_inflight)
      ev.flags |= T113_F_PREV_INFLIGHT;
    if (own->cpu != cpu) {
      ev.flags |= T113_F_MIGRATED;
      t113_inc(T113_C_MIGRATED);
    }
    if (own->gen != cur->gen)
      ev.flags |= T113_F_TAKEOVER;
    own->gen = 0;
  } else {
    ev.flags |= T113_F_NO_OWN | T113_F_TAKEOVER;
    t113_inc(T113_C_NO_OWN);
  }
  if (trace->tid != (u32)pid_tgid)
    ev.flags |= T113_F_TID_MISMATCH;

  t113_inc(T113_C_SEND);
  if (ev.flags & T113_F_TAKEOVER) {
    t113_inc(T113_C_TAKEOVER);
    if (ev.flags & T113_F_TID_MISMATCH)
      t113_inc(T113_C_TAKEOVER_TID_MISMATCH);
  } else {
    cur->sent = 1;
  }

  if (cpu == T113_CPU || (ev.flags & (T113_F_TAKEOVER | T113_F_TID_MISMATCH))) {
    if (bpf_ringbuf_output(&t113_rb, &ev, sizeof(ev), BPF_RB_NO_WAKEUP) < 0)
      t113_inc(T113_C_RB_FULL);
  }
}
