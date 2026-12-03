/* Copyright (C) 2007-2010 Open Information Security Foundation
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
 */

#ifndef SURICATA_UTIL_CPU_H
#define SURICATA_UTIL_CPU_H

/* Processors configured: */
uint16_t UtilCpuGetNumProcessorsConfigured(void);
/* Processors online: */
uint16_t UtilCpuGetNumProcessorsOnline(void);
/* Processors of the CPU affinity mask of the process: */
int32_t UtilCpuGetMaxAllowedCpu(void);
uint16_t UtilCpuForEachAllowed(void (*Callback)(int cpu, void *data), void *data);
uint16_t UtilCpuGetNumProcessorsAllowed(void);

void UtilCpuPrintSummary(void);

uint64_t UtilCpuGetTicks(void);

void UtilCpuEnableSparcMisalignEmulation(void);

#ifdef UNITTESTS
/** \brief Number of CPUs simulated by the unit tests.
 *
 * Tests that depend on the CPU layout use this fixed count so that they
 * behave the same regardless of the machine they run on. */
#define UTIL_CPU_UT_NUM_CPUS 4

/** \brief Simulate the CPUs of the system.
 *  \param allowed CPUs of the process CPU affinity mask, bit 0 is CPU 0;
 *                 0 if the mask is not known
 *
 *  0 as the CPU counts restores the system values. */
void UtilCpuSetNumProcessorsForTests(uint16_t configured, uint16_t online, uint64_t allowed);
#endif

#endif /* SURICATA_UTIL_CPU_H */
