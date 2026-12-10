<?php
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT); // lanza excepciones

$conexion = new mysqli('localhost', 'root', '', 'crud_algoritmos');
$conexion->set_charset('utf8mb4');

// Escapa texto antes de mostrarlo en HTML (evita XSS)
function e(string $texto): string {
    return htmlspecialchars($texto, ENT_QUOTES, 'UTF-8');
}