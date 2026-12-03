/* Copyright (C) 2007-2013 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

/**
 * \file
 *
 * \author Pablo Rincon Crespo <pablo.rincon.crespo@gmail.com>
 *
 * Retrieve CPU information (configured CPUs, online CPUs)
 */

#include "suricata-common.h"
#include "util-error.h"
#include "util-debug.h"
#include "util-cpu.h"
#include "util-byte.h"

/**
 * Ok, if they should use sysconf, check that they have the macro's
 * (syscalls) defined;
 *
 * Note: For windows it's different; Check the following:
 *      SYSTEM_INFO info;
 *      GetSystemInfo(&info);
 *      -> info.dwNumberOfProcessors;
 */
#ifdef _SC_NPROCESSORS_CONF
#define SYSCONF_NPROCESSORS_CONF_COMPAT
#endif

#ifdef _SC_NPROCESSORS_ONLN
#define SYSCONF_NPROCESSORS_ONLN_COMPAT
#endif

/* This one is available on Solaris 10 */
#ifdef _SC_NPROCESSORS_MAX
#define SYSCONF_NPROCESSORS_MAX_COMPAT
#endif

#ifdef UNITTESTS
/* CPUs of the simulated CPU affinity mask, one bit per CPU */
#define UNITTEST_CPUS_ALLOWED_MAX 64

static uint16_t unittest_cpus_configured = 0;
static uint16_t unittest_cpus_online = 0;
static uint64_t unittest_cpus_allowed = 0;

void UtilCpuSetNumProcessorsForTests(uint16_t configured, uint16_t online, uint64_t allowed)
{
    unittest_cpus_configured = configured;
    unittest_cpus_online = online;
    unittest_cpus_allowed = allowed;
}
#endif

#if defined(__linux__)
/**
 * \brief Get the CPU affinity mask Suricata was started with
 *
 * The mask is read on the first call, which UtilCpuPrintSummary() makes at
 * startup. Later the calling thread can be pinned, as the main thread is by
 * the DPDK EAL initialization, and its mask is not the one of the process.
 *
 * \retval the mask, NULL if not known
 */
static const cpu_set_t *UtilCpuGetAllowedSet(void)
{
    static cpu_set_t set;
    static bool loaded = false;
    static bool known = false;
    if (!loaded) {
        CPU_ZERO(&set);
        known = (sched_getaffinity(0, sizeof(set), &set) == 0);
        loaded = true;
    }
    return known ? &set : NULL;
}
#endif

/**
 * \brief Get the number of cpus configured in the system
 * \retval 0 if the syscall is not available or we have an error;
 *           otherwise it will return the number of cpus configured
 */
uint16_t UtilCpuGetNumProcessorsConfigured(void)
{
#ifdef UNITTESTS
    if (unittest_cpus_configured > 0) {
        return unittest_cpus_configured;
    }
#endif
#ifdef SYSCONF_NPROCESSORS_CONF_COMPAT
	long nprocs = -1;
    nprocs = sysconf(_SC_NPROCESSORS_CONF);
    if (nprocs < 1) {
        SCLogError("Couldn't retrieve the number of cpus "
                   "configured (%s)",
                strerror(errno));
        return 0;
    }

    if (nprocs > UINT16_MAX) {
        SCLogDebug("It seems that there are more than %d CPUs "
                   "configured on this system. You can modify util-cpu.{c,h} "
                   "to use uint32_t to support it", UINT16_MAX);
        return UINT16_MAX;
    }

    return (uint16_t)nprocs;
#elif OS_WIN32
    int64_t nprocs = 0;
    const char* envvar = getenv("NUMBER_OF_PROCESSORS");
    if (envvar != NULL) {
        if (StringParseInt64(&nprocs, 10, 0, envvar) < 0) {
            SCLogWarning("Invalid value for number of "
                         "processors: %s",
                    envvar);
            return 0;
        }
    }
    if (nprocs < 1) {
        SCLogError("Couldn't retrieve the number of cpus "
                   "configured from the NUMBER_OF_PROCESSORS environment variable");
        return 0;
    }
    return (uint16_t)nprocs;
#else
    SCLogError("Couldn't retrieve the number of cpus "
               "configured, sysconf macro unavailable");
    return 0;
#endif
}

/**
 * \brief Get the number of cpus online in the system
 * \retval 0 if the syscall is not available or we have an error;
 *           otherwise it will return the number of cpus online
 */
uint16_t UtilCpuGetNumProcessorsOnline(void)
{
#ifdef UNITTESTS
    if (unittest_cpus_online > 0) {
        return unittest_cpus_online;
    }
#endif
#ifdef SYSCONF_NPROCESSORS_ONLN_COMPAT
    long nprocs = -1;
    nprocs = sysconf(_SC_NPROCESSORS_ONLN);
    if (nprocs < 1) {
        SCLogError("Couldn't retrieve the number of cpus "
                   "online (%s)",
                strerror(errno));
        return 0;
    }

    if (nprocs > UINT16_MAX) {
        SCLogDebug("It seems that there are more than %d CPUs online. "
                   "You can modify util-cpu.{c,h} to use uint32_t to "
                   "support it", UINT16_MAX);
        return UINT16_MAX;
    }

    return (uint16_t)nprocs;
#elif OS_WIN32
	return UtilCpuGetNumProcessorsConfigured();
#else
    SCLogError("Couldn't retrieve the number of cpus online, "
               "synconf macro unavailable");
    return 0;
#endif
}

/**
 * \brief Get the highest CPU of the CPU affinity mask of the process
 *
 * Some libcs, like musl, count only the CPUs of this mask as configured,
 * e.g. 4 in a container limited to CPUs 8-11.
 *
 * \retval the CPU ID, -1 if not known
 */
int32_t UtilCpuGetMaxAllowedCpu(void)
{
#ifdef UNITTESTS
    if (unittest_cpus_configured > 0 || unittest_cpus_online > 0) {
        for (int cpu = UNITTEST_CPUS_ALLOWED_MAX - 1; cpu >= 0; cpu--) {
            if (unittest_cpus_allowed & BIT_U64(cpu)) {
                return cpu;
            }
        }
        return -1;
    }
#endif
#if defined(__linux__)
    const cpu_set_t *set = UtilCpuGetAllowedSet();
    if (set != NULL) {
        for (int cpu = CPU_SETSIZE - 1; cpu >= 0; cpu--) {
            if (CPU_ISSET(cpu, set)) {
                return cpu;
            }
        }
    }
#endif
    return -1;
}

/**
 * \brief Call a function for each CPU of the CPU affinity mask of the
 *        process, the CPUs Suricata can run on
 *
 * \param Callback function to call with the CPU ID, NULL to only count
 * \param data passed to the callback
 *
 * \retval number of the CPUs, 0 if not known
 */
uint16_t UtilCpuForEachAllowed(void (*Callback)(int cpu, void *data), void *data)
{
    uint16_t cnt = 0;
#ifdef UNITTESTS
    if (unittest_cpus_configured > 0 || unittest_cpus_online > 0) {
        for (int cpu = 0; cpu < UNITTEST_CPUS_ALLOWED_MAX; cpu++) {
            if (unittest_cpus_allowed & BIT_U64(cpu)) {
                if (Callback != NULL) {
                    Callback(cpu, data);
                }
                cnt++;
            }
        }
        return cnt;
    }
#endif
#if defined(__linux__)
    const cpu_set_t *set = UtilCpuGetAllowedSet();
    if (set != NULL) {
        for (int cpu = 0; cpu < CPU_SETSIZE; cpu++) {
            if (CPU_ISSET(cpu, set)) {
                if (Callback != NULL) {
                    Callback(cpu, data);
                }
                cnt++;
            }
        }
    }
#endif
    return cnt;
}

/**
 * \brief Get the number of CPUs Suricata can run on: the CPUs of the CPU
 *        affinity mask of the process, the online CPUs if it is not known
 */
uint16_t UtilCpuGetNumProcessorsAllowed(void)
{
    uint16_t cnt = UtilCpuForEachAllowed(NULL, NULL);
    return cnt > 0 ? cnt : UtilCpuGetNumProcessorsOnline();
}

/**
 * \brief Print a summary of CPUs detected (configured, online and of the CPU
 *        affinity mask of the process)
 */
void UtilCpuPrintSummary(void)
{
    uint16_t cpus_conf = UtilCpuGetNumProcessorsConfigured();
    uint16_t cpus_online = UtilCpuGetNumProcessorsOnline();

    SCLogDebug("CPUs Summary: ");
    if (cpus_conf > 0)
        SCLogDebug("CPUs configured: %"PRIu16, cpus_conf);
    if (cpus_online > 0)
        SCLogInfo("CPUs/cores online: %"PRIu16, cpus_online);
#if defined(__linux__)
    const cpu_set_t *allowed = UtilCpuGetAllowedSet();
    if (allowed != NULL && CPU_COUNT(allowed) != cpus_online) {
        SCLogInfo("CPUs/cores in the CPU affinity mask: %d", CPU_COUNT(allowed));
    }
#endif
    if (cpus_online == 0 && cpus_conf == 0)
        SCLogInfo("Couldn't retrieve any information of CPU's, please, send your operating "
                  "system info and check util-cpu.{c,h}");
}

/**
 * Get the current number of ticks from the CPU.
 *
 * \todo We'll have to deal with removing ticks from the extra cpuids in between
 *       2 calls.
 */
uint64_t UtilCpuGetTicks(void)
{
    uint64_t val;
#if defined(__GNUC__) && (defined(__x86_64) || defined(_X86_64_) || defined(ia_64) || defined(__i386__))
#if defined(__x86_64) || defined(_X86_64_) || defined(ia_64)
    __asm__ __volatile__ (
    "xorl %%eax,%%eax\n\t"
    "cpuid\n\t"
    ::: "%rax", "%rbx", "%rcx", "%rdx");
#else
    __asm__ __volatile__ (
    "xorl %%eax,%%eax\n\t"
    "pushl %%ebx\n\t"
    "cpuid\n\t"
    "popl %%ebx\n\t"
    ::: "%eax", "%ecx", "%edx");
#endif
    uint32_t a, d;
    __asm__ __volatile__ ("rdtsc" : "=a" (a), "=d" (d));
    val = ((uint64_t)a) | (((uint64_t)d) << 32);
#if defined(__x86_64) || defined(_X86_64_) || defined(ia_64)
    __asm__ __volatile__ (
    "xorl %%eax,%%eax\n\t"
    "cpuid\n\t"
    ::: "%rax", "%rbx", "%rcx", "%rdx");
#else
    __asm__ __volatile__ (
    "xorl %%eax,%%eax\n\t"
    "pushl %%ebx\n\t"
    "cpuid\n\t"
    "popl %%ebx\n\t"
    ::: "%eax", "%ecx", "%edx");
#endif

#elif defined(__GNUC__) && defined(__aarch64__)
    __asm__ __volatile__("isb\n\t"
                         "mrs %0,  cntvct_el0\n\t"
                         : "=r"(val));
#else /* #if defined(__GNU__) */
//#warning Using inferior version of UtilCpuGetTicks
    struct timeval now;
    gettimeofday(&now, NULL);
    val = (now.tv_sec * 1000000) + now.tv_usec;
#endif
    return val;
}

/**
 * \brief Handle memory access miss align on SPARC processors
 */
void UtilCpuEnableSparcMisalignEmulation(void)
{
/* 'ta 6' tells the kernel to synthesize any unaligned accesses this process
 * makes, instead of just signalling an error and terminating the process.
 */
#ifdef __sparc
    __asm("ta 6");
#endif /* __sparc */
}
