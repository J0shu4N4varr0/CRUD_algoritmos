<?php
session_start();
require_once __DIR__ . '/../includes/database.php';

// 1. Solo usuarios con sesión
if (empty($_SESSION['usuario_id'])) {
    header('Location: login.php');
    exit;
}
$id = (int) $_SESSION['usuario_id'];

// 2. Token CSRF
if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
}

$errores = [];
$exito = false;

// 3. Cargar datos actuales
$stmt = $conexion->prepare('SELECT nombre, apellido, email, password_hash FROM usuarios WHERE id = ?');
$stmt->bind_param('i', $id);
$stmt->execute();
$usuario = $stmt->get_result()->fetch_assoc();
$stmt->close();

if (!$usuario) { // la cuenta ya no existe
    session_destroy();
    header('Location: login.php');
    exit;
}

$valores = [
    'name'     => $usuario['nombre'],
    'lastname' => $usuario['apellido'],
    'email'    => $usuario['email'],
];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!hash_equals($_SESSION['csrf'], $_POST['csrf'] ?? '')) {
        http_response_code(403);
        exit('Solicitud no válida.');
    }

    $nombre   = trim($_POST['name'] ?? '');
    $apellido = trim($_POST['lastname'] ?? '');
    $email    = strtolower(trim($_POST['email'] ?? ''));
    $actual   = $_POST['current_password'] ?? '';
    $nueva    = $_POST['new_password'] ?? '';
    $confirm  = $_POST['confirm_password'] ?? '';

    $valores = ['name' => $nombre, 'lastname' => $apellido, 'email' => $email];

    if ($nombre === '' || mb_strlen($nombre) > 100) {
        $errores[] = 'El nombre es obligatorio (máximo 100 caracteres).';
    }
    if ($apellido === '' || mb_strlen($apellido) > 100) {
        $errores[] = 'El apellido es obligatorio (máximo 100 caracteres).';
    }
    if (!filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($email) > 255) {
        $errores[] = 'El correo electrónico no es válido.';
    }

    // La contraseña solo se cambia si escribió una nueva
    $cambiaPassword = $nueva !== '';
    if ($cambiaPassword) {
        if (!password_verify($actual, $usuario['password_hash'])) {
            $errores[] = 'La contraseña actual no es correcta.';
        }
        if (strlen($nueva) < 8
            || !preg_match('/[a-z]/', $nueva)
            || !preg_match('/[A-Z]/', $nueva)
            || !preg_match('/[0-9]/', $nueva)
            || !preg_match('/[^a-zA-Z0-9]/', $nueva)) {
            $errores[] = 'La nueva contraseña debe tener al menos 8 caracteres, con mayúscula, minúscula, número y un símbolo.';
        }
        if ($nueva !== $confirm) {
            $errores[] = 'Las contraseñas nuevas no coinciden.';
        }
    }

    if (!$errores) {
        try {
            // El correo no puede pertenecer a OTRO usuario
            $stmt = $conexion->prepare('SELECT id FROM usuarios WHERE email = ? AND id <> ?');
            $stmt->bind_param('si', $email, $id);
            $stmt->execute();
            $ocupado = $stmt->get_result()->fetch_assoc();
            $stmt->close();

            if ($ocupado) {
                $errores[] = 'Ese correo ya está registrado por otra cuenta.';
            } else {
                if ($cambiaPassword) {
                    $hash = password_hash($nueva, PASSWORD_DEFAULT);
                    $stmt = $conexion->prepare(
                        'UPDATE usuarios SET nombre = ?, apellido = ?, email = ?, password_hash = ? WHERE id = ?'
                    );
                    $stmt->bind_param('ssssi', $nombre, $apellido, $email, $hash, $id);
                } else {
                    $stmt = $conexion->prepare(
                        'UPDATE usuarios SET nombre = ?, apellido = ?, email = ? WHERE id = ?'
                    );
                    $stmt->bind_param('sssi', $nombre, $apellido, $email, $id);
                }
                $stmt->execute();
                $stmt->close();

                $_SESSION['usuario_nombre'] = $nombre;
                $exito = true;
            }
        } catch (mysqli_sql_exception $e) {
            if ($e->getCode() === 1062) {
                $errores[] = 'Ese correo ya está registrado por otra cuenta.';
            } else {
                error_log('Modificación: ' . $e->getMessage());
                $errores[] = 'No se pudieron guardar los cambios.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="stylesheet" href="estilos.css">
    <title>Modificar cuenta</title>
</head>
<body>
    <nav>
        <a href="index.php" class="btn">Inicio</a>
    </nav>

    <?php if ($exito): ?>
        <p class="exito" role="status">Datos actualizados correctamente.</p>
    <?php endif; ?>
    <?php if ($errores): ?>
        <div class="errores" role="alert">
            <?php foreach ($errores as $error): ?>
                <p><?= e($error) ?></p>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

    <form action="" method="post" class="login-form-2">
        <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">

        <label for="name">Nombre:</label>
        <input type="text" id="name" name="name" value="<?= e($valores['name']) ?>" required>

        <label for="lastname">Apellido:</label>
        <input type="text" id="lastname" name="lastname" value="<?= e($valores['lastname']) ?>" required>

        <label for="email">Correo electrónico:</label>
        <input type="email" id="email" name="email" value="<?= e($valores['email']) ?>" required>

        <p>Deja estos campos vacíos si no quieres cambiar tu contraseña.</p>
        <label for="current_password">Contraseña actual:</label>
        <input type="password" id="current_password" name="current_password" autocomplete="current-password">

        <label for="new_password">Nueva contraseña:</label>
        <input type="password" id="new_password" name="new_password" autocomplete="new-password">

        <label for="confirm_password">Confirmar nueva contraseña:</label>
        <input type="password" id="confirm_password" name="confirm_password" autocomplete="new-password">

        <button type="submit">Guardar cambios</button>
    </form>
</body>
</html>