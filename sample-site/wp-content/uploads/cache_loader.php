<?php
// Inert security scanner test fixture (never executed)
// Triggers MAL-EVAL-DECODE and MAL-HEX-PAYLOAD heuristic rules
$testHex = "\x65\x76\x61\x6c\x28\x24\x78\x29\x3b";
if (false) {
    eval(base64_decode("ZXZhbCgkX1BPU1RbJ2NtZCddKTs="));
}
