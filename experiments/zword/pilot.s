.intel_syntax noprefix
.global threshold
.type threshold,@function
threshold:
  xor eax,eax
  cmp edi,7
  setge al
  ret
.size threshold,.-threshold
.global sum2
.type sum2,@function
sum2:
  lea eax,[rdi+rsi]
  ret
.size sum2,.-sum2
.global _start
.type _start,@function
_start:
  mov edi,8
  call threshold
  cmp eax,1
  jne fail
  mov edi,2
  call threshold
  test eax,eax
  jne fail
  mov edi,17
  mov esi,25
  call sum2
  cmp eax,42
  jne fail
  xor edi,edi
  mov eax,60
  syscall
fail:
  mov edi,1
  mov eax,60
  syscall
.size _start,.-_start
