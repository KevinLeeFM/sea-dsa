target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

define i32 @byte_reload() {
entry:
  %referent = alloca i32, align 4
  %slot = alloca ptr, align 8
  store ptr %referent, ptr %slot, align 8
  %raw = load i8, ptr %slot, align 1
  %result = zext i8 %raw to i32
  ret i32 %result
}
