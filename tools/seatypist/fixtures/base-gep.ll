target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

define i32 @base_gep() {
entry:
  %referent = alloca i32, align 4
  %record = alloca {i64, ptr}, align 8
  %field = getelementptr {i64, ptr}, ptr %record, i32 0, i32 1
  store i32 17, ptr %referent, align 4
  store i64 9, ptr %record, align 8
  store ptr %referent, ptr %field, align 8
  %loaded = load ptr, ptr %field, align 8
  %value = load i32, ptr %loaded, align 4
  ret i32 %value
}
