// arm-linux-gnueabi-gcc -O2 -mthumb -march=armv7-a -fPIC -nostdlib -shared -Wl,-z,max-page-size=0x1000 \
//   -Wl,-z,noseparate-code -Wl,--build-id=none -o arm_thumb_then_plt_le32.so arm_thumb_then_plt_le32.c
extern int ext(int);
__attribute__((section(".init"))) int foo(int x) { return x + 1; }
__attribute__((target("arm"))) int bar(int x) { return ext(x) + 2; }
