target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

define i32 @same_slot_overwrite() {
entry:
  %first = alloca i32, align 4
  %second = alloca i32, align 4
  %slot = alloca ptr, align 8
  store i32 17, ptr %first, align 4
  store i32 9, ptr %second, align 4
  store ptr %first, ptr %slot, align 8
  store ptr %second, ptr %slot, align 8
  %loaded = load ptr, ptr %slot, align 8
  %value = load i32, ptr %loaded, align 4
  ret i32 %value
}
