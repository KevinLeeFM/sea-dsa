target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-unknown-linux-gnu"

define i32 @different_nested(i1 %take_left) {
entry:
  %first = alloca i32, align 4
  %second = alloca double, align 8
  %left = alloca ptr, align 8
  %right = alloca ptr, align 8
  store i32 17, ptr %first, align 4
  store double 2.500000e+00, ptr %second, align 8
  store ptr %first, ptr %left, align 8
  store ptr %second, ptr %right, align 8
  %selected = select i1 %take_left, ptr %left, ptr %right
  %check = icmp eq ptr %selected, %left
  %a = load ptr, ptr %left, align 8
  %b = load ptr, ptr %right, align 8
  %x = load i32, ptr %a, align 4
  %y = load double, ptr %b, align 8
  %k = zext i1 %check to i32
  %result = add i32 %x, %k
  ret i32 %result
}
