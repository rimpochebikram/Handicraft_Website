<?php
declare(strict_types=1);

session_start();

/* Clear all session variables */
$_SESSION = [];

/* Delete the session cookie */
if (ini_get('session.use_cookies')) {
    $params = session_get_cookie_params();
    setcookie(
        session_name(),
        '',
        time() - 42000,
        $params['path'],
        $params['domain'],
        (bool)$params['secure'],
        (bool)$params['httponly']
    );
}

/* Destroy session */
session_destroy();

/* Optional: start a fresh session id (extra safe) */
session_start();
session_regenerate_id(true);

/* Redirect to homepage */
header("Location: index.php");
exit;
?>

