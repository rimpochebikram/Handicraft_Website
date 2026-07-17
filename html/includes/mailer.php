<?php
// includes/mailer.php
declare(strict_types=1);

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;

require_once __DIR__ . '/../vendor/autoload.php';
require_once __DIR__ . '/smtp_config.php';

function sendAdminOrderAlert(array $order, array $items): bool
{
    $mail = new PHPMailer(true);

    try {
        // SMTP
        $mail->isSMTP();
        $mail->Host       = SMTP_HOST;
        $mail->SMTPAuth   = true;
        $mail->Username   = SMTP_USER;
        $mail->Password   = SMTP_PASS;
        $mail->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
        $mail->Port       = SMTP_PORT;

        // From / To
        $mail->setFrom(SMTP_USER, 'Handicraft Store');
        $mail->addAddress(ALERT_TO_EMAIL, ALERT_TO_NAME);

        // Subject
        $orderNo = !empty($order['order_number']) ? (string)$order['order_number'] : ('#' . (string)$order['id']);
        $mail->isHTML(true);
        $mail->Subject = "New Order Received: {$orderNo}";

        // Items HTML
        $itemsHtml = "<table border='1' cellpadding='8' cellspacing='0' style='border-collapse:collapse;width:100%'>
            <tr>
              <th align='left'>Product</th>
              <th align='left'>Price</th>
              <th align='left'>Qty</th>
              <th align='left'>Total</th>
            </tr>";

        foreach ($items as $it) {
            $p  = htmlspecialchars((string)($it['product_name'] ?? ''), ENT_QUOTES, 'UTF-8');
            $up = number_format((float)($it['unit_price'] ?? 0), 0);
            $q  = (int)($it['quantity'] ?? 0);
            $lt = number_format((float)($it['line_total'] ?? 0), 0);

            $itemsHtml .= "<tr>
                <td>{$p}</td>
                <td>Rs. {$up}</td>
                <td>{$q}</td>
                <td>Rs. {$lt}</td>
            </tr>";
        }
        $itemsHtml .= "</table>";

        // Body
        $fullName = htmlspecialchars((string)($order['full_name'] ?? ''), ENT_QUOTES, 'UTF-8');
        $email    = htmlspecialchars((string)($order['email'] ?? ''), ENT_QUOTES, 'UTF-8');
        $phone    = htmlspecialchars((string)($order['phone'] ?? ''), ENT_QUOTES, 'UTF-8');
        $address  = htmlspecialchars((string)($order['address'] ?? ''), ENT_QUOTES, 'UTF-8');
        $pay      = htmlspecialchars((string)($order['payment_method'] ?? ''), ENT_QUOTES, 'UTF-8');
        $total    = number_format((float)($order['total_amount'] ?? 0), 0);

        $mail->Body = "
            <h2>New Order Alert</h2>
            <p><b>Order:</b> {$orderNo}</p>
            <p><b>Name:</b> {$fullName}</p>
            <p><b>Email:</b> {$email}</p>
            <p><b>Phone:</b> {$phone}</p>
            <p><b>Address:</b> {$address}</p>
            <p><b>Payment:</b> {$pay}</p>
            <p><b>Total:</b> Rs. {$total}</p>
            <hr>
            <h3>Items</h3>
            {$itemsHtml}
        ";

        $mail->AltBody = "New order {$orderNo} | Total Rs. {$total}";

        $mail->send();
        return true;

    } catch (Exception $e) {
        error_log("SMTP Email Failed: " . $mail->ErrorInfo);
        return false;
    }
}

