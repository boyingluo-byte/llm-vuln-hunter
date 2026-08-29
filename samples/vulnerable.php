<?php
// Intentionally vulnerable demo (PHP) for LLM Vuln Hunter. DO NOT DEPLOY.
// Each block plants a classic web vulnerability for the scanner to find.

$db_pass = "root123456";                       // CWE-798: hardcoded secret

// CWE-89: SQL injection (unsanitised $_GET into query)
$id  = $_GET['id'];
$res = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);

// CWE-78: OS command injection
$host = $_GET['host'];
system("ping -c 1 " . $host);

// CWE-79: reflected XSS
echo $_GET['name'];

// CWE-22 / LFI: file inclusion from user input
include($_GET['page'] . ".php");

// CWE-502: insecure deserialization of a cookie
$obj = unserialize($_COOKIE['data']);
?>
