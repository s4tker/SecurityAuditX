<?php
// DELIBERATELY VULNERABLE LAB.
use App\Http\Controllers\OrderController;
use Illuminate\Support\Facades\Route;

Route::post('/login', [OrderController::class, 'login']);
Route::get('/orders/{id}', [OrderController::class, 'show']);
Route::put('/orders/{id}', [OrderController::class, 'update'])->middleware('auth:sanctum');
Route::get('/reports', [OrderController::class, 'report']);
Route::post('/stripe/webhook', [OrderController::class, 'webhook']);
