<?php
$host = "db";            // ✅ Docker service name
$user = "testuser";     // ✅ from docker-compose.yml
$pass = "testpass";     // ✅ from docker-compose.yml
$db   = "testdb";       // ✅ from docker-compose.yml

$con = new mysqli($host, $user, $pass, $db);

if ($con->connect_error) {
    die("Database connection failed: " . $con->connect_error);
}
?>
