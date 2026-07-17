<?php
declare(strict_types=1);

require_once __DIR__ . '/includes/app.php';

/* ===========================
   Safety / helpers
=========================== */
if (!function_exists('h')) {
  function h($v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
}

if (!function_exists('safe_image_src')) {
  function safe_image_src(?string $src): string {
    $src = trim((string)$src);
    if ($src === '' || preg_match('~^\s*(javascript:|data:)~i', $src)) return 'assets/no-image.png';
    if (strpos($src, '..') !== false) return 'assets/no-image.png';
    $isHttp = (bool)preg_match('~^https?://~i', $src);
    $isRelative = (bool)preg_match('~^[a-zA-Z0-9_\-./]+$~', $src);
    return ($isHttp || $isRelative) ? $src : 'assets/no-image.png';
  }
}

/* Ensure CSRF helpers exist (some app.php already provides them) */
if (!function_exists('csrf_token')) {
  function csrf_token(): string {
    if (session_status() !== PHP_SESSION_ACTIVE) session_start();
    if (empty($_SESSION['csrf_token'])) $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf_token'];
  }
}
if (!function_exists('csrf_validate')) {
  function csrf_validate(?string $token): bool {
    return isset($_SESSION['csrf_token']) && is_string($token) && hash_equals($_SESSION['csrf_token'], $token);
  }
}

/* Cart badge helper */
function cart_count(): int {
  return (isset($_SESSION['cart']) && is_array($_SESSION['cart']))
    ? (int)array_sum(array_map('intval', $_SESSION['cart']))
    : 0;
}

/* ===========================
   Detect optional schema
=========================== */
$hasCategory  = function_exists('column_exists') ? column_exists($con, 'products', 'category') : false;
$hasFeatured  = function_exists('column_exists') ? column_exists($con, 'products', 'is_featured') : false;
$hasDesc      = function_exists('column_exists') ? column_exists($con, 'products', 'description') : false;

/* ===========================
   Get product id
=========================== */
$id = (int)($_GET['id'] ?? 0);
if ($id <= 0) {
  http_response_code(404);
  die("Product not found.");
}

/* ===========================
   Fetch product
=========================== */
$cols = "id, name, price, image";
if ($hasCategory) $cols .= ", category";
if ($hasFeatured) $cols .= ", is_featured";
if ($hasDesc)     $cols .= ", description";

$stmt = $con->prepare("SELECT $cols FROM products WHERE id=? LIMIT 1");
$stmt->bind_param('i', $id);
$stmt->execute();
$res = $stmt->get_result();
$product = $res ? $res->fetch_assoc() : null;
$stmt->close();

if (!$product) {
  http_response_code(404);
  die("Product not found.");
}

/* ===========================
   Safe values
=========================== */
$cartCount = cart_count();

$pname  = (string)($product['name'] ?? '');
$pprice = (float)($product['price'] ?? 0);
$pimg   = safe_image_src($product['image'] ?? '');
$pcat   = $hasCategory ? trim((string)($product['category'] ?? '')) : '';
if ($pcat === '') $pcat = $hasCategory ? 'General' : 'Handmade';

$pdesc  = $hasDesc ? trim((string)($product['description'] ?? '')) : '';
if ($pdesc === '') {
  $pdesc = "Authentic handmade craft from Nepal — carefully crafted by local artisans for collectors and gifting.";
}

/* ===========================
   Related products
=========================== */
$related = [];

if ($hasCategory && $pcat !== '') {
  $stmtRel = $con->prepare("
    SELECT id, name, price, image" . ($hasCategory ? ", category" : "") . "
    FROM products
    WHERE category = ? AND id <> ?
    ORDER BY id DESC
    LIMIT 4
  ");
  $stmtRel->bind_param('si', $pcat, $id);
} else {
  $stmtRel = $con->prepare("
    SELECT id, name, price, image" . ($hasCategory ? ", category" : "") . "
    FROM products
    WHERE id <> ?
    ORDER BY id DESC
    LIMIT 4
  ");
  $stmtRel->bind_param('i', $id);
}

$stmtRel->execute();
$resRel = $stmtRel->get_result();
while ($r = $resRel->fetch_assoc()) {
  $r['image'] = safe_image_src($r['image'] ?? '');
  $related[] = $r;
}
$stmtRel->close();

/* Simple renderer (related items) */
function render_related_card(array $row, bool $hasCategory): void {
  $pid   = (int)($row['id'] ?? 0);
  $name  = (string)($row['name'] ?? '');
  $price = (float)($row['price'] ?? 0);
  $img   = (string)($row['image'] ?? 'assets/no-image.png');
  $cat   = $hasCategory ? (string)($row['category'] ?? '') : '';

  ?>
  <article class="card">
    <a class="media" href="product.php?id=<?= $pid ?>" aria-label="View <?= h($name) ?>">
      <img loading="lazy" src="<?= h($img) ?>" alt="<?= h($name) ?>" onerror="this.src='assets/no-image.png';">
    </a>
    <div class="body">
      <div class="title"><?= h($name) ?></div>
      <div class="meta">
        <div class="price">Rs. <?= number_format($price, 0) ?></div>
        <div class="muted"><?= $hasCategory ? h($cat ?: 'General') : "Handmade" ?></div>
      </div>
      <div class="actions">
        <button class="btn btn-primary" type="button" data-action="add" data-pid="<?= $pid ?>">
          <i class="fa fa-cart-plus"></i> Add
        </button>
        <a class="btn btn-outline" href="product.php?id=<?= $pid ?>">
          <i class="fa fa-eye"></i> View
        </a>
      </div>
    </div>
  </article>
  <?php
}

$siteName = "Handicraft Store";
$siteDesc = $pdesc;

/* CSRF for JS */
$csrf = csrf_token();
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title><?= h($pname) ?> | <?= h($siteName) ?></title>
<meta name="description" content="<?= h($siteDesc) ?>">
<meta name="theme-color" content="#0f172a">

<link rel="icon" href="/rimpoche_logo.png" sizes="any">
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Playfair+Display:wght@600;700&family=Roboto:wght@300;400;500;700&display=swap" rel="stylesheet">

<!-- Product JSON-LD -->
<script type="application/ld+json">
<?= json_encode([
  "@context" => "https://schema.org",
  "@type" => "Product",
  "name" => $pname,
  "image" => [$pimg],
  "description" => $pdesc,
  "offers" => [
    "@type" => "Offer",
    "priceCurrency" => "NPR",
    "price" => number_format($pprice, 2, '.', ''),
    "availability" => "https://schema.org/InStock"
  ]
], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE); ?>
</script>

<style>
:root{
  --bg:#f7f6f3; --card:#fff; --text:#111827; --muted:#6b7280; --border:#e7e5e4;
  --shadow: 0 18px 50px rgba(15,23,42,.08);
  --gold:#d4af37; --gold-2:#f0c94a; --accent:#0f172a; --dark:#1f2937;
  --radius:16px; --container:1200px;
  --topbar-h:38px; --header-h:72px;
}
*{margin:0;padding:0;box-sizing:border-box}
body{
  font-family:"Roboto",system-ui,-apple-system,Segoe UI,Arial,sans-serif;
  background:
    radial-gradient(900px 450px at 20% 5%, rgba(212,175,55,.13), transparent 60%),
    radial-gradient(900px 550px at 85% 15%, rgba(31,41,55,.10), transparent 60%),
    var(--bg);
  color:var(--text);
  padding-top: calc(var(--topbar-h) + var(--header-h));
}
.container{width:min(var(--container), calc(100% - 40px));margin:0 auto;}
a{color:inherit;text-decoration:none}

/* Topbar + header */
.topbar{position:fixed;top:0;left:0;width:100%;height:var(--topbar-h);z-index:10000;background:rgba(15,23,42,.92);color:#e5e7eb;border-bottom:1px solid rgba(255,255,255,.08);backdrop-filter:blur(8px);}
.topbar-inner{height:100%;display:flex;align-items:center;justify-content:space-between;gap:14px;font-size:12px;font-weight:800;}
.topbar .pill{display:inline-flex;align-items:center;gap:8px;padding:6px 10px;border-radius:999px;background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.10);}

header{position:fixed;top:var(--topbar-h);left:0;width:100%;height:var(--header-h);z-index:9999;background:rgba(255,255,255,.75);backdrop-filter:blur(10px);border-bottom:1px solid rgba(231,229,228,.8);}
.navbar{height:100%;display:flex;align-items:center;justify-content:space-between;gap:18px;}
.brand{display:flex;align-items:center;gap:12px;}
.brand img{width:40px;height:40px;object-fit:contain;}
.brand h1{font-family:"Playfair Display",serif;font-size:20px;line-height:1.1;}
.brand small{display:block;color:var(--muted);font-weight:600;font-size:12px;margin-top:-2px;}
.nav-actions{display:flex;align-items:center;gap:10px;flex-wrap:wrap}

.btn{display:inline-flex;align-items:center;justify-content:center;gap:10px;height:40px;padding:0 14px;border-radius:999px;font-weight:800;font-size:13px;letter-spacing:.6px;border:1px solid transparent;cursor:pointer;white-space:nowrap;transition:transform .15s ease,box-shadow .2s ease,background .2s ease,border-color .2s ease;}
.btn-outline{background:transparent;border-color: rgba(31,41,55,.25);color:var(--dark);}
.btn-outline:hover{background:rgba(31,41,55,.06);transform:translateY(-1px);}
.btn-primary{background:linear-gradient(90deg,var(--accent),#111827);color:#fff;box-shadow:0 12px 25px rgba(17,24,39,.18);}
.btn-primary:hover{transform:translateY(-1px);box-shadow:0 18px 32px rgba(17,24,39,.22);}
.btn-gold{background:linear-gradient(90deg,var(--gold),var(--gold-2));color:#1a1a1a;box-shadow:0 12px 25px rgba(212,175,55,.22);}
.btn-gold:hover{transform:translateY(-1px);box-shadow:0 18px 32px rgba(212,175,55,.28);}

/* Page */
.page{padding:26px 0 54px;}
.breadcrumb{color:var(--muted);font-weight:800;font-size:13px;margin-bottom:12px;}
.layout{display:grid;grid-template-columns: 1fr 1fr;gap:18px;align-items:start;}
.panel{background:rgba(255,255,255,.92);border:1px solid rgba(231,229,228,.9);border-radius:var(--radius);box-shadow:var(--shadow);overflow:hidden;}
.panel .pad{padding:18px;}
.hero-img{height:420px;display:flex;align-items:center;justify-content:center;background:#fff;padding:16px;}
.hero-img img{width:100%;height:100%;object-fit:contain;}
.h-title{font-family:"Playfair Display",serif;font-size:32px;line-height:1.15;margin-bottom:6px;word-break:break-word;}
.tag{display:inline-flex;align-items:center;gap:8px;padding:8px 10px;border-radius:999px;font-size:12px;font-weight:900;background:rgba(212,175,55,.16);border:1px solid rgba(212,175,55,.35);margin-bottom:12px;}
.price{font-size:20px;font-weight:900;color:#b97b00;margin:10px 0;}
.desc{color:var(--muted);font-weight:600;}
.actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:14px;}
.kpis{display:flex;gap:10px;flex-wrap:wrap;margin-top:14px;}
.kpis span{display:inline-flex;align-items:center;gap:8px;padding:10px 12px;border-radius:999px;border:1px solid rgba(231,229,228,.9);background:#fff;color:var(--muted);font-weight:800;font-size:13px;}

/* Related */
.section-title{font-family:"Playfair Display",serif;font-size:22px;margin:20px 0 12px;}
.grid{display:grid;grid-template-columns:repeat(12,1fr);gap:18px;}
.card{grid-column:span 3;background:rgba(255,255,255,.94);border:1px solid rgba(231,229,228,.95);border-radius:var(--radius);box-shadow:0 10px 26px rgba(15,23,42,.06);overflow:hidden;transition:transform .2s ease, box-shadow .2s ease, border-color .2s ease;}
.card:hover{transform:translateY(-5px);box-shadow:0 18px 40px rgba(15,23,42,.10);border-color:rgba(212,175,55,.35);}
.media{height:170px;background:#fff;display:flex;align-items:center;justify-content:center;padding:12px;}
.media img{width:100%;height:100%;object-fit:contain;}
.body{padding:12px;}
.title{font-weight:900;color:var(--dark);margin-bottom:6px;word-break:break-word;}
.meta{display:flex;align-items:center;justify-content:space-between;gap:10px;}
.muted{font-size:12px;color:var(--muted);font-weight:800;}
.card .actions{margin-top:10px;}
.card .btn{height:38px;padding:0 12px;font-size:12px;}

/* Toast */
.toast{position:fixed;left:50%;bottom:18px;transform:translateX(-50%) translateY(20px);background:rgba(15,23,42,.92);color:#fff;border:1px solid rgba(255,255,255,.14);border-radius:999px;padding:10px 14px;box-shadow:0 18px 40px rgba(15,23,42,.25);opacity:0;pointer-events:none;transition:opacity .2s ease, transform .2s ease;display:flex;align-items:center;gap:10px;font-weight:800;z-index:30000;}
.toast.show{opacity:1;transform:translateX(-50%) translateY(0);}
.toast i{color:var(--gold-2);}

@media(max-width: 980px){ .layout{grid-template-columns:1fr;} .card{grid-column:span 4;} }
@media(max-width: 720px){ .card{grid-column:span 6;} }
@media(max-width: 420px){ .card{grid-column:span 12;} }
</style>
</head>

<body>
<div class="topbar">
  <div class="container topbar-inner">
    <div class="pill"><i class="fa fa-truck-fast"></i> Dispatch in 24–48h • Handmade in Nepal</div>
    <div class="pill"><i class="fa fa-shield"></i> Secure checkout</div>
  </div>
</div>

<header>
  <div class="container">
    <div class="navbar">
      <a class="brand" href="index.php">
        <img src="rimpoche_logo.png" alt="Logo">
        <div>
          <h1>Handicraft Store</h1>
          <small>Authentic handmade crafts</small>
        </div>
      </a>

      <div class="nav-actions">
        <a class="btn btn-outline" href="index.php#products"><i class="fa fa-bag-shopping"></i> Products</a>

        <a class="btn btn-outline" href="cart.php" style="position:relative;">
          <i class="fa fa-shopping-cart"></i> Cart
          <span id="cartBadge"
            style="display:<?= $cartCount > 0 ? 'inline-block' : 'none' ?>;position:absolute;top:-6px;right:-6px;background:var(--gold);color:#000;font-size:11px;font-weight:900;padding:2px 6px;border-radius:999px;">
            <?= (int)$cartCount ?>
          </span>
        </a>
      </div>
    </div>
  </div>
</header>

<main class="page">
  <div class="container">
    <div class="breadcrumb">
      <a href="index.php">Home</a> / <a href="index.php#products">Products</a> / <?= h($pname) ?>
    </div>

    <div class="layout">
      <section class="panel">
        <div class="hero-img">
          <img src="<?= h($pimg) ?>" alt="<?= h($pname) ?>" onerror="this.src='assets/no-image.png';">
        </div>
      </section>

      <section class="panel">
        <div class="pad">
          <div class="tag"><i class="fa fa-tag"></i> <?= h($pcat) ?></div>
          <div class="h-title"><?= h($pname) ?></div>
          <div class="price">Rs. <?= number_format($pprice, 0) ?></div>
          <p class="desc"><?= h($pdesc) ?></p>

          <div class="actions">
            <button class="btn btn-primary" type="button" data-action="add" data-pid="<?= (int)$product['id'] ?>">
              <i class="fa fa-cart-plus"></i> Add to Cart
            </button>
            <button class="btn btn-gold" type="button" data-action="buy" data-pid="<?= (int)$product['id'] ?>">
              <i class="fa fa-bolt"></i> Buy Now
            </button>
            <a class="btn btn-outline" href="index.php#products"><i class="fa fa-arrow-left"></i> Back</a>
          </div>

          <div class="kpis">
            <span><i class="fa fa-certificate" style="color:var(--gold)"></i> Authentic craft</span>
            <span><i class="fa fa-truck" style="color:var(--gold)"></i> Fast dispatch</span>
            <span><i class="fa fa-shield" style="color:var(--gold)"></i> Secure payment</span>
          </div>
        </div>
      </section>
    </div>

    <h3 class="section-title">Related Products</h3>
    <div class="grid">
      <?php foreach ($related as $r) render_related_card($r, $hasCategory); ?>
    </div>
  </div>
</main>

<div class="toast" id="toast" role="status" aria-live="polite">
  <i class="fa fa-check-circle"></i>
  <span id="toastText">Added</span>
</div>

<script>
const CSRF_TOKEN = <?= json_encode($csrf) ?>;

function setCartBadge(count){
  const badge = document.getElementById('cartBadge');
  if(!badge) return;
  const n = parseInt(count || 0, 10);
  badge.textContent = n;
  badge.style.display = n > 0 ? 'inline-block' : 'none';
}

let toastTimer = null;
function showToast(msg){
  const t = document.getElementById('toast');
  const txt = document.getElementById('toastText');
  if(!t || !txt) return;
  txt.textContent = msg || 'Done';
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(()=> t.classList.remove('show'), 1700);
}

async function safeJson(res){
  const text = await res.text();
  try { return JSON.parse(text); }
  catch(e){
    console.error("Invalid JSON from server:", text);
    alert("Server returned invalid response.");
    return { ok:false, error:"INVALID_RESPONSE" };
  }
}

async function addOneProduct(pid){
  const body = new URLSearchParams();
  body.set('action', 'add_one');
  body.set('csrf', CSRF_TOKEN);
  body.set('pid', pid);
  body.set('qty', 1);

  const res = await fetch('cart_ajax.php', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' },
    body: body.toString()
  });

  const data = await safeJson(res);

  if (!data.ok) {
    if (data.error === 'LOGIN_REQUIRED' && data.redirect) {
      window.location.href = data.redirect;
      return null;
    }
    alert(data.error || 'Failed to add');
    return null;
  }

  setCartBadge(data.cartCount);
  return data;
}

async function buyNow(pid, btn){
  if(btn) btn.disabled = true;

  const body = new URLSearchParams();
  body.set('csrf', CSRF_TOKEN);
  body.set('pid', pid);
  body.set('qty', 1);

  const res = await fetch('buy_now.php', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' },
    body: body.toString()
  });

  const data = await safeJson(res);
  if(btn) btn.disabled = false;

  if(!data.ok){
    if (data.error === 'LOGIN_REQUIRED' && data.redirect) {
      window.location.href = data.redirect;
      return;
    }
    alert(data.error || 'Buy Now failed');
    return;
  }

  setCartBadge(data.cartCount);
  window.location.href = data.redirect || 'checkout.php';
}

document.addEventListener('click', async (e) => {
  const btn = e.target.closest('button[data-action]');
  if(!btn) return;

  const action = btn.getAttribute('data-action');
  const pid = parseInt(btn.getAttribute('data-pid'), 10);
  if(!pid) return;

  if(action === 'add'){
    const old = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<i class="fa fa-circle-notch fa-spin"></i> Adding…';
    const r = await addOneProduct(pid);
    btn.disabled = false;
    btn.innerHTML = old;
    if(r) showToast('Added to cart');
  }

  if(action === 'buy'){
    await buyNow(pid, btn);
  }
});
</script>

</body>
</html>

