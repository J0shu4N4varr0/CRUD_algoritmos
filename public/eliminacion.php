<?php
session_start();
require_once __DIR__ . '/../includes/database.php';

if (empty($_SESSION['usuario_id'])) {
    header('Location: login.php');
    exit;
}
$id = (int) $_SESSION['usuario_id'];

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
}

$errores = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!hash_equals($_SESSION['csrf'], $_POST['csrf'] ?? '')) {
        http_response_code(403);
        exit('Solicitud no válida.');
    }

    $password = $_POST['password'] ?? '';

    try {
        $stmt = $conexion->prepare('SELECT password_hash FROM usuarios WHERE id = ?');
        $stmt->bind_param('i', $id);
        $stmt->execute();
        $usuario = $stmt->get_result()->fetch_assoc();
        $stmt->close();

        if (!$usuario || !password_verify($password, $usuario['password_hash'])) {
            $errores[] = 'La contraseña no es correcta.';
        } else {
            $stmt = $conexion->prepare('DELETE FROM usuarios WHERE id = ?');
            $stmt->bind_param('i', $id);
            $stmt->execute();
            $stmt->close();

            // Cerrar la sesión por completo
            $_SESSION = [];
            if (ini_get('session.use_cookies')) {
                $p = session_get_cookie_params();
                setcookie(session_name(), '', time() - 42000, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
            }
            session_destroy();

            header('Location: login.php');
            exit;
        }
    } catch (mysqli_sql_exception $e) {
        error_log('Eliminación: ' . $e->getMessage());
        $errores[] = 'No se pudo eliminar la cuenta.';
    }
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="stylesheet" href="estilos.css">
    <title>Eliminar cuenta</title>
</head>
<body>
    <nav>
        <a href="index.php" class="btn">Inicio</a>
    </nav>

    <?php if ($errores): ?>
        <div class="errores" role="alert">
            <?php foreach ($errores as $error): ?>
                <p><?= e($error) ?></p>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

    <form action="" method="post" class="login-form"
          onsubmit="return confirm('Esto elimina tu cuenta de forma permanente. ¿Continuar?');">
        <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
        <p>Para eliminar tu cuenta, confirma tu contraseña. Esta acción no se puede deshacer.</p>
        <label for="password">Contraseña:</label>
        <input type="password" id="password" name="password" required autocomplete="current-password">
        <button type="submit">Eliminar mi cuenta</button>
    </form>
</body>
</html>