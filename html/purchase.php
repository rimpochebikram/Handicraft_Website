<?php
require("connection.php");
session_start();

// "Buy Now" flow:
// 1) Ensure logged in
// 2) Replace cart with this single product
// 3) Redirect to checkout

$productId = isset($_GET['product_id']) ? (int)$_GET['product_id'] : 0;
if ($productId <= 0) {
  header("Location: index.php#products");
  exit;
}

if (!isset($_SESSION['user_id'])) {
  $_SESSION['redirect_after_login'] = 'purchase.php?product_id=' . $productId;
  header('Location: Userlogin.php?mode=login&redirect=' . urlencode($_SESSION['redirect_after_login']));
  exit;
}

// Check product exists (optional but professional)
$stmt = $con->prepare('SELECT id FROM products WHERE id = ?');
$stmt->bind_param('i', $productId);
$stmt->execute();
$stmt->store_result();
if ($stmt->num_rows !== 1) {
  $stmt->close();
  header("Location: index.php#products");
  exit;
}
$stmt->close();

// Replace cart with single item
$_SESSION['cart'] = [$productId => 1];

header('Location: checkout.php');
exit;

