<?php
session_start();
require_once __DIR__ . '/../includes/database.php';

$logueado = !empty($_SESSION['usuario_id']);
if ($logueado && empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="stylesheet" href="estilos.css">
    <title>Inicio</title>
</head>
<body>
    <?php if ($logueado): ?>
        <h1>Hola, <?= e($_SESSION['usuario_nombre']) ?></h1>
        <a href="modificacion.php" class="btn">Actualizar mis datos</a>
        <a href="eliminacion.php" class="btn">Eliminar mi cuenta</a>
        <form action="logout.php" method="post" style="display:inline">
            <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
            <button type="submit">Cerrar sesión</button>
        </form>
    <?php else: ?>
        <a href="login.php" class="btn">Iniciar sesión</a>
        <a href="registro.php" class="btn">Registro</a>
    <?php endif; ?>
</body>
</html>