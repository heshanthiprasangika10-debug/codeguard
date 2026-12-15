<?php
// INTENTIONALLY VULNERABLE demo file used by CodeGuard tests. Do NOT use this code.
define('DB_PASSWORD', 'r00tP@ss99');
$conn = mysqli_connect("localhost", "root", "", "shop");

$id = $_GET['id'];
$result = mysqli_query($conn, "SELECT * FROM products WHERE id = " . $id);
$user = $conn->query("SELECT * FROM users WHERE name = '$name'");

echo "Search results for: " . $_GET['q'];

include($_GET['page'] . ".php");

$output = shell_exec("ping -c 1 " . $_POST['host']);

$data = unserialize($_COOKIE['cart']);

$hash = md5($password);

$content = file_get_contents("files/" . $_GET['file']);

eval($_POST['code']);

curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
ini_set('display_errors', '1');

// Safe examples (should NOT be flagged)
$stmt = $conn->prepare("SELECT * FROM users WHERE id = ?");
echo htmlspecialchars($name, ENT_QUOTES, 'UTF-8');
$hash2 = password_hash($password, PASSWORD_DEFAULT);
