# The measurement environment of the paper, to source before building and
# running: SIMD limited to AVX2, as in the implementations we compare with.
# The compiler wrappers in eval/avx2-bin add -mno-avx512f, so -march=native
# emits no AVX-512 code; the libraries that choose their code at run time by
# CPUID are told not to use AVX-512: HEXL (LaZer's NTTs; disabling AVX512DQ
# also disables its IFMA and VBMI2 kernels), glibc's string functions and
# OpenSSL (the trustees' TLS). On a machine without AVX-512 this changes
# nothing.
_karuta_eval=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# Archives such as a zip download drop the executable bits: restore them for
# the files git marks executable, listed in eval/executables.txt.
( cd "$_karuta_eval/.." && while IFS= read -r f; do
	if [ -f "$f" ] && [ ! -x "$f" ]; then chmod +x "$f"; fi
done < eval/executables.txt )
export PATH=$_karuta_eval/avx2-bin:$PATH
export CC=gcc CXX=g++
export HEXL_DISABLE_AVX512DQ=1
export GLIBC_TUNABLES=glibc.cpu.hwcaps=-AVX512F,-AVX512VL,-AVX512BW,-AVX512DQ,-AVX512CD
export OPENSSL_ia32cap=:~0x10000
unset _karuta_eval
