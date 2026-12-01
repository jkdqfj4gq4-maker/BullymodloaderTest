SDK   := $(shell xcrun --sdk iphoneos --show-sdk-path)
CC    := xcrun -sdk iphoneos clang
FLAGS := -arch arm64 -dynamiclib -isysroot $(SDK) -miphoneos-version-min=13.0 \
         -framework Foundation -framework CoreFoundation -fobjc-arc

all:
	$(CC) $(FLAGS) file_probe.m fishhook.c -o file_probe.dylib
	ldid -S file_probe.dylib
