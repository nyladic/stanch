<?php
use Illuminate\Support\Facades\Route;

Route::get('/pricing', [PageController::class, 'pricing']);

Route::post('/invoices', [InvoiceController::class, 'store'])->middleware('auth');
