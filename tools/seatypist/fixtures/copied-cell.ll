target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1 immarg)

define i32 @copied_cell() {
entry:
  %referent = alloca i32, align 4
  %source = alloca ptr, align 8
  %destination = alloca ptr, align 8
  store i32 17, ptr %referent, align 4
  store ptr %referent, ptr %source, align 8
  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %destination, ptr align 8 %source, i64 8, i1 false)
  %loaded = load ptr, ptr %destination, align 8
  %value = load i32, ptr %loaded, align 4
  ret i32 %value
}
