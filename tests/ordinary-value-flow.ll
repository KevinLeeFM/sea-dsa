; RUN: python3 %S/check_ordinary_value_flow.py %seadsa %s %t

target datalayout = "e-m:e-i64:64-n8:16:32:64-S128"

declare void @escape(ptr)
declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg)

define i32 @overwrite() {
entry:
  %slot = alloca ptr
  %old = alloca i32
  %next = alloca i32
  store ptr %old, ptr %slot
  store ptr %next, ptr %slot
  %value = load ptr, ptr %slot
  %x = load i32, ptr %value
  %y = load i32, ptr %old
  %result = add i32 %x, %y
  ret i32 %result
}

define i32 @alternatives(i1 %condition) {
entry:
  %slot = alloca ptr
  %left = alloca i32
  %right = alloca double
  %third = alloca i32
  br i1 %condition, label %a, label %b
a:
  store ptr %left, ptr %slot
  br label %join
b:
  store ptr %right, ptr %slot
  br label %join
join:
  %value = load ptr, ptr %slot
  %x = load i32, ptr %value
  %y = load i32, ptr %left
  %z = load i32, ptr %third
  %sum = add i32 %x, %y
  %result = add i32 %sum, %z
  ret i32 %result
}

define i32 @copied() {
entry:
  %slot = alloca ptr
  %from = alloca ptr
  %target = alloca i32
  store ptr %target, ptr %from
  call void @llvm.memcpy.p0.p0.i64(ptr %slot, ptr %from, i64 8, i1 false)
  %value = load ptr, ptr %slot
  %x = load i32, ptr %value
  %y = load i32, ptr %target
  %result = add i32 %x, %y
  ret i32 %result
}

define i32 @escaped() {
entry:
  %slot = alloca ptr
  %target = alloca i32
  store ptr %target, ptr %slot
  call void @escape(ptr %slot)
  %value = load ptr, ptr %slot
  %x = load i32, ptr %value
  %y = load i32, ptr %target
  %result = add i32 %x, %y
  ret i32 %result
}

define i32 @incoming(ptr %slot) {
entry:
  %target = alloca i32
  %value = load ptr, ptr %slot
  %x = load i32, ptr %value
  %y = load i32, ptr %target
  %result = add i32 %x, %y
  ret i32 %result
}

define i32 @uninitialized(i1 %condition) {
entry:
  %slot = alloca ptr
  %target = alloca i32
  br i1 %condition, label %a, label %join
a:
  store ptr %target, ptr %slot
  br label %join
join:
  %value = load ptr, ptr %slot
  %x = load i32, ptr %value
  %y = load i32, ptr %target
  %result = add i32 %x, %y
  ret i32 %result
}

define i32 @backedge(i1 %again) {
entry:
  %slot = alloca ptr
  %initial = alloca i32
  %later = alloca i32
  store ptr %initial, ptr %slot
  br label %loop
loop:
  %value = load ptr, ptr %slot
  %x = load i32, ptr %value
  %y = load i32, ptr %initial
  %result = add i32 %x, %y
  store ptr %later, ptr %slot
  br i1 %again, label %loop, label %exit
exit:
  ret i32 %result
}

define i32 @representation(i64 %bits) {
entry:
  %slot = alloca ptr
  %target = alloca i32
  store i64 %bits, ptr %slot
  %value = load ptr, ptr %slot
  %x = load i32, ptr %value
  %y = load i32, ptr %target
  %result = add i32 %x, %y
  ret i32 %result
}
