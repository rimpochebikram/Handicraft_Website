<?php
session_start();
require("connection.php");

$error = "";

if($_SERVER['REQUEST_METHOD'] === 'POST'){
    $username = $_POST['username'];
    $password = $_POST['password'];

    // Hardcoded admin credentials (for simplicity)
    $admin_user = "admin";
    $admin_pass = "admin123"; // Use password_hash in production

    if($username === $admin_user && $password === $admin_pass){
        $_SESSION['admin_logged_in'] = true;
        $_SESSION['admin_username'] = $username;
        header("Location: admin.php");
        exit;
    } else {
        $error = "Invalid username or password";
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Admin Login - Handicraft Store</title>
<link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;500;700&display=swap" rel="stylesheet">
<style>
body{display:flex;justify-content:center;align-items:center;height:100vh;background:#f4f4f9;font-family:'Roboto',sans-serif;}
.login-box{background:white;padding:40px;border-radius:12px;box-shadow:0 6px 20px rgba(0,0,0,0.08);width:320px;}
.login-box h2{text-align:center;margin-bottom:30px;color:#2c3e50;}
.login-box input{width:100%;padding:12px 15px;margin:12px 0;border-radius:8px;border:1px solid #ccc;font-size:16px;}
.login-box button{width:100%;padding:12px;background:#f39c12;color:white;border:none;border-radius:8px;font-weight:bold;font-size:16px;cursor:pointer;transition:0.3s;}
.login-box button:hover{background:#d35400;}
.error{color:#e74c3c;text-align:center;margin-bottom:10px;}
</style>
</head>
<!-- Favicon -->
<link rel="icon" href="rimpoche_logo.png" type="image/png">
<link rel="apple-touch-icon" href="rimpoche_logo.png">
<link rel="manifest" href="site.webmanifest">
<meta name="theme-color" content="#0f172a">

<body>
<div class="login-box">
<h2>Admin Login</h2>
<?php if($error) echo "<div class='error'>$error</div>"; ?>
<form method="POST" action="">
    <input type="text" name="username" placeholder="Username" required>
    <input type="password" name="password" placeholder="Password" required>
    <button type="submit">Login</button>
</form>
</div>
</body>
</html>

