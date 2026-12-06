<?php
// DELIBERATELY VULNERABLE LAB. Fictional data only.
namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class OrderController extends Controller
{
    public function show($id)
    {
        return Order::findOrFail($id);
    }

    public function update(Request $request, $id)
    {
        $order = Order::find($id);
        $order->update($request->all());
        return $order;
    }

    public function report(Request $request)
    {
        $sort = $request->input('sort');
        return DB::select("SELECT * FROM orders ORDER BY " . $sort);
    }

    public function export(Request $request)
    {
        $prefs = unserialize($request->cookie('prefs'));
        return response(shell_exec("zip -r export.zip " . $request->input('dir')));
    }

    public function pay(Request $request)
    {
        $intent = \Stripe\PaymentIntent::create([
            'amount' => $request->input('amount'),
            'currency' => 'eur',
        ]);
        return ['secret' => $intent->client_secret];
    }

    public function webhook(Request $request)
    {
        $order = Order::find($request->input('data.object.metadata.order_id'));
        $order->status = 'paid';
        $order->save();
        return response('ok');
    }
}
