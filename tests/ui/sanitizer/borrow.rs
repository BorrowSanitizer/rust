//@ needs-sanitizer-support
//@ needs-sanitizer-borrow
//@ ignore-cross-compile
//
//@ compile-flags: -Z sanitizer=borrow -O -g -C unsafe-allow-abi-mismatch=sanitizer
//
//@ run-pass
//@ ignore-backends: gcc

use std::hint::black_box;

fn main() {
    let x = 1;
    let rx = &x;
    foo(black_box(rx as *const i32));
}

fn foo(ptr: *const i32) {
    unsafe { *(ptr as *mut i32) = 1 };
}
