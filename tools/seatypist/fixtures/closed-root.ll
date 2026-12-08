target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

@other_state = internal global i32 0

define i32 @closed_root() {
entry:
  %value = alloca i32, align 4
  %slot = alloca ptr, align 8
  %other_slot = alloca i64, align 8
  store i32 9, ptr %value, align 4
  store ptr %value, ptr %slot, align 8
  store i64 17, ptr %other_slot, align 8
  %loaded = load ptr, ptr %slot, align 8
  %read = load i32, ptr %loaded, align 4
  %other = load i64, ptr %other_slot, align 8
  %narrow = trunc i64 %other to i32
  %result = add i32 %read, %narrow
  ret i32 %result
}

define i32 @unrelated() {
entry:
  store i32 43, ptr @other_state, align 4
  %loaded = load i32, ptr @other_state, align 4
  ret i32 %loaded
}
