ARCHS = arm64
TARGET = iphone:clang:latest:13.0
THEOS_DEVICE_IP =

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME = file_probe

file_probe_FILES = file_probe.m fishhook.c
file_probe_CFLAGS = -fobjc-arc
file_probe_FRAMEWORKS = Foundation CoreFoundation AudioToolbox

include $(THEOS_MAKE_PATH)/library.mk
