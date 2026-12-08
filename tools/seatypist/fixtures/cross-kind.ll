target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

define i32 @cross_kind() {
entry:
  %referent = alloca i32, align 4
  %pointer_slot = alloca ptr, align 8
  %integer_slot = alloca i64, align 8
  store i32 17, ptr %referent, align 4
  store ptr %referent, ptr %pointer_slot, align 8
  store i64 9, ptr %integer_slot, align 8
  %loaded = load ptr, ptr %pointer_slot, align 8
  %value = load i32, ptr %loaded, align 4
  %integer = load i64, ptr %integer_slot, align 8
  %low = trunc i64 %integer to i32
  %result = add i32 %value, %low
  ret i32 %result
}
