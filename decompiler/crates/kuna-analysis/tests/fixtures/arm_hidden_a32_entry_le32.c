// arm-linux-gnueabi-gcc -O2 -shared -fPIC -march=armv7-a -mthumb -nostdlib -Wl,-e,bar -Wl,-z,max-page-size=0x1000 \
//   -Wl,-z,noseparate-code -Wl,--build-id=none -o arm_hidden_a32_entry_le32.so arm_hidden_a32_entry_le32.c
int foo(int x) { return x + 1; }
__attribute__((visibility("hidden"), target("arm"))) int bar(int x) { return x + 2; }
