// arm-linux-gnueabi-gcc -march=armv7-a -shared -nostdlib -O2 -fPIC -Wl,-z,max-page-size=0x1000 \
//   -Wl,-z,noseparate-code -Wl,--build-id=none -o arm_mixed_isa_le32.so arm_mixed_isa_le32.c
__attribute__((target("thumb"))) int foo(int x) { return x + 1; }
__attribute__((target("arm"))) int bar(int x) { return x + 2; }
