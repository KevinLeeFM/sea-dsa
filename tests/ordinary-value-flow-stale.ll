; RUN: %seadsa --sea-dsa-aa-eval --sea-dsa-ordinary-value-flow --sea-dsa-ordinary-value-flow-report=%t %s 2>&1 | grep 'preprocessing changed the module'
; RUN: python3 -c 'import json, sys; assert json.load(open(sys.argv[1])) == {"valid": False, "loads": []}' %t

target datalayout = "e-m:e-i64:64-n8:16:32:64-S128"

define i8 @roundtrip(ptr %pointer) {
entry:
  %integer = ptrtoint ptr %pointer to i64
  %address = inttoptr i64 %integer to ptr
  %value = load i8, ptr %address
  ret i8 %value
}
