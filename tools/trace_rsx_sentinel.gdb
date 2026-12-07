set pagination off
set print thread-events off
set breakpoint pending on
set environment PPU_WVAL 0x01526780
set environment PPU_WVAL_LO 0x01000000
set environment PPU_WVAL_HI 0x02000000
break func_005EB68C
run
# Match tools/launch.sh's existing boot-time label workaround exactly.
set {unsigned char}((char*)vm_base + 0x20000403) = 1
disable 1
# 0x01526780 = 0x01526750 + 0x30, the list head's next/prev pair.
watch *(unsigned int*)((char*)vm_base + 0x01526780)
commands
  silent
  printf "\n[RSX SENTINEL] next changed to 0x%08X, thread=%d\n", *(unsigned int*)((char*)vm_base + 0x01526780), $_thread
  bt 20
  continue
end
watch *(unsigned int*)((char*)vm_base + 0x01526784)
commands
  silent
  printf "\n[RSX SENTINEL] prev changed to 0x%08X, thread=%d\n", *(unsigned int*)((char*)vm_base + 0x01526784), $_thread
  bt 20
  continue
end
# At 0x00205028, r3/r4 are the allocator and candidate pointer respectively;
# stop only for the sentinel, then preserve the guest stack and registers.
break func_00205028
condition 4 *(unsigned long long*)($rdi + 32) == 0x01526780
commands
  silent
  printf "\n[RSX SENTINEL FREE CANDIDATE] allocator=0x%08X pointer=0x%08X\n", *(unsigned int*)($rdi + 24), *(unsigned int*)($rdi + 32)
  bt 24
  continue
end
continue
