/*
 * daedalus_vm_ops.h -- per-opcode semantic handlers of the Daedalus VM.
 *
 * Internal header: included by daedalus_vm.c only. The handlers were the
 * bodies of dvm_run's dispatch switch until the stage-2 phase-A extraction
 * pulled them into uniform-signature functions; they are non-static so the
 * generated threaded-dispatch spine (daedalus_fragments.asm, emitted by
 * daedalus/generate_fragments.py) can call them by name.
 *
 * Uniform contract:
 *   int dvm_op_<NAME>(DaedalusVM *vm, const uint8_t *ip)
 *     vm  interpreter state; ip points at the instruction's opcode byte
 *         (operands live at ip+1), in code or in the resident block window
 *     return 0 = completed, dispatch continues
 *            positive = HALT status (dvm_op_HALT only, already validated)
 *            -1 = VM fault
 *   Semantics own pc: they advance it by their static length or overwrite it
 *   with an absolute target. The dispatch tail never advances pc.
 */
#pragma once

#include "daedalus_vm.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- stack manipulation */
int dvm_op_HALT(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_NOP(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_PUSH_IMM8(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_PUSH_IMM32(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_PUSH_IMM64(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_POP(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_DUP(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_SWAP(DaedalusVM *vm, const uint8_t *ip);

/* ---- arithmetic */
int dvm_op_ADD(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_SUB(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_XOR(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_AND(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_OR(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_SHL(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_SHR(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_MUL(DaedalusVM *vm, const uint8_t *ip);

/* ---- memory */
int dvm_op_LOAD8(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_LOAD32(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_LOAD64(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_STORE8(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_STORE32(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_STORE64(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_STORE128(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_LOAD128A(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_STORE128A(DaedalusVM *vm, const uint8_t *ip);

/* ---- atomic read-modify-write */
int dvm_op_XADD8(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_XADD16(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_XADD32(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_XADD64(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_XCHG8(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_XCHG16(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_XCHG32(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_XCHG64(DaedalusVM *vm, const uint8_t *ip);

/* ---- SSE2 scalar double */
int dvm_op_F64ADD(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_F64SUB(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_F64MUL(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_F64DIV(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_F64MAX(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_F64MIN(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_F64COMI(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_F64UCOMI(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_F64SQRT(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_I64TOF64(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_F64TOI32T(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_F64TOI64T(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_F32TOF64(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_F64TOF32(DaedalusVM *vm, const uint8_t *ip);

/* ---- integer block */
int dvm_op_UDIV128(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_SDIV128(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_LZCNT64(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_CMPXCHG8(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_CMPXCHG16(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_CMPXCHG32(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_CMPXCHG64(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_CPUID(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_REP_STOS8(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_REP_STOS16(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_REP_STOS32(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_REP_STOS64(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_XGETBV(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_BSR32(DaedalusVM *vm, const uint8_t *ip);

/* ---- comparison */
int dvm_op_CMP_EQ(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_CMP_LT(DaedalusVM *vm, const uint8_t *ip);

/* ---- control flow */
int dvm_op_JMP(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_JZ(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_JNZ(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_CALL(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_RET(DaedalusVM *vm, const uint8_t *ip);

/* ---- data access */
int dvm_op_PUSH_ARG(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_LOCAL_ADDR(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_DATA_ADDR(DaedalusVM *vm, const uint8_t *ip);

/* ---- native crypto operations */
int dvm_op_N_SHA256(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_N_HKDF(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_N_XOR_BUF(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_N_GETENV(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_N_SETENV_NULL(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_N_HEX_DECODE(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_N_ZERO_MEM(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_N_SCATTER_INIT(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_N_COPY_MEM(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_N_XOR_REPEAT(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_N_XOR_CONST(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_N_CALL_PTR(DaedalusVM *vm, const uint8_t *ip);

/* ---- v2 */
int dvm_op_DIV(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_MOD(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_NEG(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_NOT(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_CMP_GT(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_CMP_GE(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_CMP_NE(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_PUSH_IMM16(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_LOAD16(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_STORE16(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_ROT3(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_PICK(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_CALL_IMPORT(DaedalusVM *vm, const uint8_t *ip);

#ifdef DVM_SHUFFLED
/* ---- decoy canonical IDs 0x80..0x90 (semantically no-op noise) */
int dvm_op_DECOY_0(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_DECOY_1(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_DECOY_2(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_DECOY_3(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_DECOY_4(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_DECOY_5(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_DECOY_6(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_DECOY_7(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_DECOY_8(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_DECOY_9(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_DECOY_10(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_DECOY_11(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_DECOY_12(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_DECOY_13(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_DECOY_14(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_DECOY_15(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_DECOY_16(DaedalusVM *vm, const uint8_t *ip);
#endif /* DVM_SHUFFLED */

#ifdef DVM_TIER2_FAULT_OPS
/* ---- Tier-2 exception-frame fault opcodes (development scaffolding) */
int dvm_op_FAULT_RAISE(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_FAULT_RAISE_RECORD(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_FAULT_BEGIN_TRY(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_FAULT_END_TRY(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_FAULT_HANDLER_DISPATCH(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_FAULT_CONTINUE(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_FAULT_RETHROW(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_CLEANUP_PUSH(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_CLEANUP_POP(DaedalusVM *vm, const uint8_t *ip);
int dvm_op_CLEANUP_POP_QUIET(DaedalusVM *vm, const uint8_t *ip);
#endif /* DVM_TIER2_FAULT_OPS */

#ifdef __cplusplus
}
#endif
