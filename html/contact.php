<?php
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

// Database connection
$conn = new mysqli(
    "db",             // service name
    "testuser",       // MYSQL_USER
    "testpass",       // MYSQL_PASSWORD
    "handicraft_db"   // MYSQL_DATABASE
);

$conn->set_charset("utf8mb4");

// Get form data safely
$full_name = $_POST['full_name'] ?? '';
$email     = $_POST['email'] ?? '';
$message   = $_POST['message'] ?? '';

// Basic validation
if (empty($full_name) || empty($email) || empty($message)) {
    die("All fields are required.");
}

// Prepare SQL (SECURE)
$stmt = $conn->prepare(
    "INSERT INTO contacts (full_name, email, message) VALUES (?, ?, ?)"
);
$stmt->bind_param("sss", $full_name, $email, $message);

// Execute
$stmt->execute();

echo "<h2>Thank you!</h2>";
echo "<p>Your message has been sent successfully.</p>";

$stmt->close();
$conn->close();
?>

