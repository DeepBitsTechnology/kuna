// arm-linux-gnueabi-gcc -O2 -mthumb -march=armv7-a -fPIC -nostdlib -shared -Wl,-e,foo -Wl,-z,max-page-size=0x1000 \
//   -Wl,-z,noseparate-code -Wl,--build-id=none -o arm_thumb_entry_then_plt_le32.so arm_thumb_entry_then_plt_le32.c
// arm_thumb_entry_then_longplt_le32.so: the same command with -Wl,--long-plt.
extern int ext(int);
__attribute__((section(".init"), visibility("hidden"))) int foo(int x) { return x + 1; }
__attribute__((target("arm"))) int bar(int x) { return ext(x) + 2; }
