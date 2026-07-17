<?php
declare(strict_types=1);

session_start();
require __DIR__ . '/connection.php';

/* ===========================
   Security: Session Hardening
=========================== */
session_regenerate_id(true);

/* ===========================
   Helpers
=========================== */
function h(string $v): string {
    return htmlspecialchars($v, ENT_QUOTES, 'UTF-8');
}

function is_safe_redirect(string $r): bool {
    if ($r === '') return false;
    if (str_contains($r, "\n") || str_contains($r, "\r")) return false;
    if (preg_match('#^(https?:)?//#i', $r)) return false;
    if (stripos($r, 'javascript:') === 0) return false;
    return (bool)preg_match('/^[a-zA-Z0-9_\-\/]+\.(php|html)(\?.*)?$/', $r);
}

/* ===========================
   Controller Logic
=========================== */

// Capture Redirect
if (isset($_GET['redirect'])) {
    $r = (string)$_GET['redirect'];
    if (is_safe_redirect($r)) {
        $_SESSION['redirect_after_login'] = $r;
    }
}

// Product Redirect Logic
if (isset($_GET['product_id'])) {
    $_SESSION['redirect_after_login'] = "purchase.php?product_id=" . (int)$_GET['product_id'];
}

$mode = ($_GET['mode'] ?? 'login') === 'signup' ? 'signup' : 'login';
$error = '';
$success_msg = '';

// Check for success message from redirect
if (isset($_GET['registered']) && $_GET['registered'] == 1) {
    $success_msg = "Account created successfully! Please log in.";
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    // --- SIGNUP LOGIC ---
    if ($mode === 'signup') {
        $full_name = trim((string)($_POST['full_name'] ?? ''));
        $email = trim((string)($_POST['email'] ?? ''));
        $password = (string)($_POST['password'] ?? '');
        $confirm_password = (string)($_POST['confirm_password'] ?? '');

        if ($full_name === '' || $email === '' || $password === '' || $confirm_password === '') {
            $error = "Please fill in all required fields.";
        } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $error = "Please enter a valid email address.";
        } elseif ($password !== $confirm_password) {
            $error = "Passwords do not match.";
        } elseif (strlen($password) < 6) {
            $error = "Password must be at least 6 characters long.";
        } else {
            // Check existence
            $stmt = $con->prepare("SELECT id FROM userlogin WHERE email = ? LIMIT 1");
            $stmt->bind_param("s", $email);
            $stmt->execute();
            $stmt->store_result();

            if ($stmt->num_rows > 0) {
                $error = "This email is already registered.";
            } else {
                $hashed_password = password_hash($password, PASSWORD_DEFAULT);
                $stmt2 = $con->prepare("INSERT INTO userlogin (full_name, email, password) VALUES (?, ?, ?)");
                $stmt2->bind_param("sss", $full_name, $email, $hashed_password);

                if ($stmt2->execute()) {
                    $stmt2->close();
                    $stmt->close();
                    header("Location: Userlogin.php?mode=login&registered=1");
                    exit;
                } else {
                    $error = "System error during signup. Please try again.";
                }
                $stmt2->close();
            }
            $stmt->close();
        }

    // --- LOGIN LOGIC ---
    } else {
        $email = trim((string)($_POST['email'] ?? ''));
        $password = (string)($_POST['password'] ?? '');

        if ($email === '' || $password === '') {
            $error = "Please enter your email and password.";
        } else {
            $stmt = $con->prepare("SELECT id, full_name, password FROM userlogin WHERE email = ? LIMIT 1");
            $stmt->bind_param("s", $email);
            $stmt->execute();
            $res = $stmt->get_result();

            if ($row = $res->fetch_assoc()) {
                if (password_verify($password, (string)$row['password'])) {
                    session_regenerate_id(true);
                    $_SESSION['user_id'] = (int)$row['id'];
                    $_SESSION['user_name'] = (string)$row['full_name'];

                    $redirect = $_SESSION['redirect_after_login'] ?? 'index.php';
                    unset($_SESSION['redirect_after_login']);

                    if (!is_safe_redirect($redirect)) {
                        $redirect = 'index.php';
                    }

                    header("Location: " . $redirect);
                    exit;
                } else {
                    $error = "Invalid credentials provided.";
                }
            } else {
                $error = "No account found with that email.";
            }
            $stmt->close();
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= $mode === 'signup' ? 'Join Rimpoche Handicraft' : 'Welcome Back'; ?> | Rimpoche</title>

    <link rel="icon" href="rimpoche_logo.png" type="image/png">

    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=Poppins:wght@500;600;700&display=swap" rel="stylesheet">

    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">

    <style>
        :root {
            /* Brand */
            --navy-950:#0b1220;
            --navy-900:#0f172a;
            --navy-800:#1e293b;

            --gold-500:#d4a373;
            --gold-600:#b5835a;

            /* Accent (handicraft) */
            --clay-500:#c46b4f;
            --sage-500:#4a7c59;

            /* UI */
            --bg:#0b1220;
            --surface:#ffffff;
            --text:#0f172a;
            --muted:#64748b;
            --border:#e2e8f0;
            --ring: rgba(212,163,115,.28);

            /* Status */
            --err-bg:#fef2f2;
            --err:#ef4444;
            --ok-bg:#f0fdf4;
            --ok:#16a34a;

            --shadow: 0 26px 70px rgba(2, 6, 23, .35);
            --radius: 24px;
        }

        * { margin:0; padding:0; box-sizing:border-box; }

        body{
            font-family:'Inter', sans-serif;
            min-height:100vh;
            display:flex;
            align-items:center;
            justify-content:center;
            padding: 22px;
            color:#fff;

            background:
              radial-gradient(1200px 700px at 20% 10%, rgba(212,163,115,.22), transparent 55%),
              radial-gradient(900px 600px at 85% 35%, rgba(196,107,79,.16), transparent 60%),
              radial-gradient(1100px 700px at 30% 90%, rgba(74,124,89,.14), transparent 55%),
              linear-gradient(135deg, var(--navy-950), var(--navy-900));
        }

        /* Outer shell */
        .auth-shell{
            width: 100%;
            max-width: 1040px;
            border-radius: var(--radius);
            overflow:hidden;
            box-shadow: var(--shadow);
            border: 1px solid rgba(255,255,255,.08);
            background: rgba(255,255,255,.04);
            backdrop-filter: blur(10px);
        }

        /* Split layout */
        .auth-grid{
            display:grid;
            grid-template-columns: 1.15fr .85fr;
            min-height: 640px;
        }

        /* LEFT: handicraft story */
        .brand-side{
            position:relative;
            padding: 56px 56px 46px;
            background:
              linear-gradient(135deg, rgba(15,23,42,.88), rgba(30,41,59,.86)),
              url('') no-repeat center/cover;
            overflow:hidden;
        }

        /* Decorative Nepali-inspired pattern (CSS-only) */
        .brand-side:before{
            content:'';
            position:absolute;
            inset:-60px;
            background:
              radial-gradient(circle at 20px 20px, rgba(212,163,115,.14) 2px, transparent 2.2px) 0 0/38px 38px,
              radial-gradient(circle at 10px 10px, rgba(255,255,255,.05) 1px, transparent 1.2px) 0 0/20px 20px;
            transform: rotate(10deg);
            opacity:.8;
            pointer-events:none;
        }

        .brand-content{ position:relative; z-index:2; }

        .topbar{
            display:flex;
            align-items:center;
            gap:14px;
            margin-bottom: 26px;
        }

        .logo{
            width: 52px; height: 52px;
            border-radius: 14px;
            background: linear-gradient(180deg, var(--gold-500), var(--gold-600));
            display:flex; align-items:center; justify-content:center;
            color: var(--navy-950);
            box-shadow: 0 12px 30px rgba(0,0,0,.25);
        }

        .brand-name{
            display:flex;
            flex-direction:column;
            line-height:1.1;
        }
        .brand-name strong{
            font-family:'Poppins', sans-serif;
            font-size: 18px;
            letter-spacing:.2px;
        }
        .brand-name span{
            font-size: 13px;
            opacity:.8;
        }

        .headline{
            font-family:'Poppins', sans-serif;
            font-size: clamp(30px, 3.2vw, 44px);
            line-height: 1.08;
            margin-top: 8px;
        }

        .subtext{
            margin-top: 14px;
            font-size: 15.5px;
            line-height: 1.75;
            color: rgba(255,255,255,.82);
            max-width: 56ch;
        }

        .pill-row{
            margin-top: 22px;
            display:flex;
            flex-wrap:wrap;
            gap:10px;
        }

        .pill{
            display:inline-flex;
            align-items:center;
            gap:10px;
            padding: 10px 12px;
            border-radius: 999px;
            border: 1px solid rgba(255,255,255,.12);
            background: rgba(255,255,255,.06);
            color: rgba(255,255,255,.88);
            font-weight: 600;
            font-size: 13px;
        }
        .pill i{ color: var(--gold-500); }

        .featured{
            margin-top: 26px;
            display:grid;
            grid-template-columns: 1fr 1fr;
            gap: 14px;
        }

        .mini-card{
            border-radius: 18px;
            padding: 14px 14px;
            border: 1px solid rgba(255,255,255,.12);
            background: rgba(0,0,0,.18);
        }
        .mini-card h4{
            font-family:'Poppins', sans-serif;
            font-size: 14px;
            margin-bottom: 6px;
        }
        .mini-card p{
            font-size: 12.8px;
            line-height: 1.55;
            color: rgba(255,255,255,.78);
        }

        /* RIGHT: form */
        .form-side{
            background: rgba(255,255,255,.96);
            color: var(--text);
            padding: 46px 44px;
            display:flex;
            flex-direction:column;
            justify-content:center;
            position:relative;
        }

        .form-side:before{
            content:'';
            position:absolute;
            inset:0;
            background:
              radial-gradient(700px 320px at 70% -10%, rgba(212,163,115,.18), transparent 60%),
              radial-gradient(520px 260px at -10% 35%, rgba(74,124,89,.10), transparent 60%);
            pointer-events:none;
        }

        .form-inner{ position:relative; z-index:2; }

        .form-title{
            font-family:'Poppins', sans-serif;
            font-size: 22px;
            margin-bottom: 6px;
        }
        .form-subtitle{
            color: var(--muted);
            margin-bottom: 20px;
            font-size: 14px;
            line-height: 1.6;
        }

        .alert{
            padding: 12px 12px;
            border-radius: 14px;
            font-size: 13.5px;
            margin-bottom: 14px;
            display:flex;
            align-items:flex-start;
            gap:10px;
            line-height:1.45;
        }
        .alert i{ margin-top:2px; }
        .alert-error{ background: var(--err-bg); color: var(--err); border:1px solid #fecaca; }
        .alert-success{ background: var(--ok-bg); color: var(--ok); border:1px solid #bbf7d0; }

        form{ display:grid; gap: 14px; }

        .input-group label{
            display:block;
            font-size: 12.5px;
            font-weight: 700;
            color: #0f172a;
            margin-bottom: 7px;
        }

        .input-wrapper{ position:relative; }

        .input-wrapper input{
            width:100%;
            padding: 13px 44px 13px 44px;
            border: 1.8px solid var(--border);
            border-radius: 14px;
            font-size: 14.5px;
            color: #0f172a;
            background:#fff;
            transition: box-shadow .15s ease, border-color .15s ease, transform .10s ease;
        }
        .input-wrapper input:focus{
            outline:none;
            border-color: rgba(212,163,115,.95);
            box-shadow: 0 0 0 5px var(--ring);
            transform: translateY(-1px);
        }

        .input-wrapper i.icon{
            position:absolute;
            left: 14px;
            top: 50%;
            transform: translateY(-50%);
            color: #94a3b8;
            pointer-events:none;
        }
        .toggle-password{
            position:absolute;
            right: 14px;
            top: 50%;
            transform: translateY(-50%);
            color: #94a3b8;
            cursor:pointer;
            font-size: 14px;
        }
        .toggle-password:hover{ color: #334155; }

        .hint{
            margin-top: 6px;
            font-size: 12px;
            color: var(--muted);
            display:flex;
            align-items:center;
            gap:8px;
        }
        .strength{
            height: 8px;
            width: 100%;
            background: #e2e8f0;
            border-radius: 999px;
            overflow:hidden;
        }
        .strength > div{
            height: 100%;
            width: 0%;
            background: linear-gradient(90deg, var(--clay-500), var(--gold-500), var(--sage-500));
            transition: width .2s ease;
        }

        .btn-submit{
            width:100%;
            padding: 14px;
            border:none;
            border-radius: 14px;
            cursor:pointer;
            font-weight: 800;
            font-size: 15px;
            color:#fff;
            background: linear-gradient(180deg, var(--navy-900), var(--navy-800));
            box-shadow: 0 14px 30px rgba(15,23,42,.18);
            transition: transform .08s ease, filter .2s ease, box-shadow .2s ease;
        }
        .btn-submit:hover{
            filter: brightness(1.03);
            box-shadow: 0 18px 40px rgba(15,23,42,.22);
            transform: translateY(-1px);
        }
        .btn-submit:active{ transform: translateY(0px); }

        .auth-switch{
            text-align:center;
            margin-top: 16px;
            font-size: 13px;
            color: var(--muted);
        }
        .auth-switch a{
            color: var(--gold-600);
            text-decoration:none;
            font-weight: 800;
            margin-left: 6px;
        }
        .auth-switch a:hover{ text-decoration:underline; }

        .links-row{
            display:flex;
            justify-content:space-between;
            gap: 10px;
            margin-top: -6px;
            font-size: 12.5px;
        }
        .links-row a{
            color: #475569;
            font-weight: 700;
            text-decoration:none;
        }
        .links-row a:hover{ text-decoration:underline; }

        /* Mobile */
        .mobile-brand{
            display:none;
            margin-bottom: 16px;
            text-align:center;
        }
        .mobile-brand .logo{
            margin: 0 auto 10px;
        }
        .mobile-brand .tag{
            color: var(--muted);
            font-size: 13px;
        }

        @media (max-width: 920px){
            .auth-grid{ grid-template-columns: 1fr; }
            .brand-side{ display:none; }
            .form-side{ padding: 34px 22px; border-radius: var(--radius); }
            .mobile-brand{ display:block; }
        }
    </style>
</head>
<body>

<div class="auth-shell">
  <div class="auth-grid">

    <!-- LEFT: Handicraft story -->
    <aside class="brand-side">
      <div class="brand-content">
        <div class="topbar">
          <div class="brand-name">
            <strong>Rimpoche Aruna Handicraft</strong>
          </div>
        </div>

        <h1 class="headline">
          Where Metal Becomes a Masterpiece.
        </h1>

        <p class="subtext">
          Discover Nepal’s timeless craftsmanship — Each piece is carefully shaped and finished by skilled hands, bringing out rich details, smooth textures, and a lasting shine that stands the test of time.
        </p>

        <div class="pill-row">
          <div class="pill"><i class="fa-solid fa-leaf"></i> Natural materials</div>
          <div class="pill"><i class="fa-solid fa-award"></i> Quality checked</div>
          <div class="pill"><i class="fa-solid fa-truck-fast"></i> Fast delivery</div>
        </div>

        <div class="featured">
          <div class="mini-card">
            <h4><i class="fa-solid fa-gem" style="color:var(--gold-500)"></i> Premium Collection</h4>
            <p>Handpicked crafts for gifting, rituals, and elegant interiors — made to last.</p>
          </div>
          <div class="mini-card">
            <h4><i class="fa-solid fa-shield-heart" style="color:var(--gold-500)"></i> Trusted Store</h4>
            <p>Secure checkout + verified purchases. Your details are protected.</p>
          </div>
        </div>
      </div>
    </aside>

    <!-- RIGHT: Form -->
    <main class="form-side">
      <div class="form-inner">

        <div class="mobile-brand">
          <div class="logo"><i class="fa-solid fa-mountain-sun"></i></div>
          <div style="font-family:'Poppins',sans-serif; font-weight:800; color:#0f172a;">Rimpoche Handicraft</div>
          <div class="tag">Authentic handmade crafts from Nepal</div>
        </div>

        <h2 class="form-title"><?= $mode === 'signup' ? 'Create your account' : 'Welcome back' ?></h2>
        <p class="form-subtitle">
          <?= $mode === 'signup'
              ? 'Join to track orders, save your details, and get a smoother checkout experience.'
              : 'Sign in to continue shopping and manage your account.' ?>
        </p>

        <?php if ($error): ?>
          <div class="alert alert-error">
            <i class="fa-solid fa-circle-exclamation"></i>
            <span><?= h($error) ?></span>
          </div>
        <?php endif; ?>

        <?php if ($success_msg): ?>
          <div class="alert alert-success">
            <i class="fa-solid fa-check-circle"></i>
            <span><?= h($success_msg) ?></span>
          </div>
        <?php endif; ?>

        <form method="POST" autocomplete="on">

          <?php if ($mode === 'signup'): ?>
            <div class="input-group">
              <label for="full_name">Full Name</label>
              <div class="input-wrapper">
                <input id="full_name" type="text" name="full_name" placeholder="e.g., Test" required>
                <i class="fa-regular fa-user icon"></i>
              </div>
            </div>
          <?php endif; ?>

          <div class="input-group">
            <label for="email">Email Address</label>
            <div class="input-wrapper">
              <input id="email" type="email" name="email" placeholder="Enter Your Email Address" required>
              <i class="fa-regular fa-envelope icon"></i>
            </div>
          </div>

          <div class="input-group">
            <label for="password">Password</label>
            <div class="input-wrapper">
              <input type="password" name="password" id="password" placeholder="••••••••" required>
              <i class="fa-solid fa-lock icon"></i>
              <i class="fa-regular fa-eye toggle-password" onclick="togglePass('password', this)"></i>
            </div>

            <?php if ($mode === 'signup'): ?>
              <div class="hint">
                <span style="min-width:110px; font-weight:700;">Strength</span>
                <div class="strength" aria-hidden="true"><div id="pwbar"></div></div>
              </div>
              <div class="hint" id="capsWarn" style="display:none; color:#b91c1c;">
                <i class="fa-solid fa-triangle-exclamation"></i> Caps Lock is ON
              </div>
            <?php endif; ?>
          </div>

          <?php if ($mode === 'signup'): ?>
            <div class="input-group">
              <label for="confirm_password">Confirm Password</label>
              <div class="input-wrapper">
                <input type="password" name="confirm_password" id="confirm_password" placeholder="••••••••" required>
                <i class="fa-solid fa-lock icon"></i>
                <i class="fa-regular fa-eye toggle-password" onclick="togglePass('confirm_password', this)"></i>
              </div>
            </div>
          <?php else: ?>
            <div class="links-row">
              <a href="Userlogin.php?mode=signup<?= isset($_GET['product_id']) ? '&product_id='.(int)$_GET['product_id'] : '' ?>">Create account</a>
            </div>
          <?php endif; ?>

          <button type="submit" class="btn-submit">
            <?= $mode === 'signup' ? 'Create Account' : 'Sign In' ?>
          </button>
        </form>

        <div class="auth-switch">
          <?php $query_append = isset($_GET['product_id']) ? '&product_id='.(int)$_GET['product_id'] : ''; ?>

          <?php if ($mode === 'signup'): ?>
            Already have an account?
            <a href="?mode=login<?= $query_append ?>">Log in</a>
          <?php else: ?>
            Don’t have an account?
            <a href="?mode=signup<?= $query_append ?>">Sign up free</a>
          <?php endif; ?>
        </div>

      </div>
    </main>

  </div>
</div>

<script>
  function togglePass(fieldId, icon) {
    const input = document.getElementById(fieldId);
    if (!input) return;
    if (input.type === "password") {
      input.type = "text";
      icon.classList.remove("fa-eye");
      icon.classList.add("fa-eye-slash");
    } else {
      input.type = "password";
      icon.classList.remove("fa-eye-slash");
      icon.classList.add("fa-eye");
    }
  }

  // Password strength (signup only)
  (function () {
    const pw = document.getElementById('password');
    const bar = document.getElementById('pwbar');
    const caps = document.getElementById('capsWarn');
    if (!pw || !bar) return;

    function scorePassword(v){
      let s = 0;
      if (!v) return 0;
      if (v.length >= 6) s += 20;
      if (v.length >= 10) s += 20;
      if (/[A-Z]/.test(v)) s += 15;
      if (/[a-z]/.test(v)) s += 15;
      if (/[0-9]/.test(v)) s += 15;
      if (/[^A-Za-z0-9]/.test(v)) s += 15;
      return Math.min(100, s);
    }

    pw.addEventListener('input', () => {
      bar.style.width = scorePassword(pw.value) + '%';
    });

    pw.addEventListener('keyup', (e) => {
      if (!caps) return;
      caps.style.display = (e.getModifierState && e.getModifierState('CapsLock')) ? 'flex' : 'none';
    });
  })();
</script>

</body>
</html>

