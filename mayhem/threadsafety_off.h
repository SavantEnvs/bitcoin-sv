// Force-included (-include) into every TU of the mayhem builds.
// clang 19 (the base image's compiler) rejects src/sync.h's `ACQUIRE(ms...)`
// ("attribute 'acquire_capability' does not support argument pack expansion");
// upstream targets a newer clang. The thread-safety attributes are static-analysis
// annotations only, so pre-define the header guard of src/threadsafety.h and expand
// every macro to nothing -- exactly what upstream does for non-clang compilers.
#ifndef BITCOIN_THREADSAFETY_H
#define BITCOIN_THREADSAFETY_H
#define CAPABILITY(x)
#define LOCKABLE
#define SCOPED_CAPABILITY
#define SCOPED_LOCKABLE
#define GUARDED_BY(x)
#define ACQUIRE(...)
#define RELEASE(...)
#define TRY_ACQUIRE(...)
#define EXCLUSIVE_LOCK_FUNCTION(...)
#define EXCLUSIVE_TRYLOCK_FUNCTION(...)
#define UNLOCK_FUNCTION(...)
#define ACQUIRE_SHARED(...)
#define RELEASE_SHARED(...)
#define TRY_ACQUIRE_SHARED(...)
#define REQUIRES(...)
#define EXCLUDES(...)
#define LOCKS_EXCLUDED(...)
#define NO_THREAD_SAFETY_ANALYSIS
#define REENTRANT_CAPABILITY
#endif
