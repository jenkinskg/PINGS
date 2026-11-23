package com.keith.ittools;

import android.Manifest;
import android.app.*;
import android.os.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.net.*;
import android.net.wifi.*;
import android.webkit.*;
import android.view.WindowManager;
import com.chaquo.python.*;
import com.chaquo.python.android.AndroidPlatform;
import org.json.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;

public class MainActivity extends Activity {
 private WebView web;
 private final ExecutorService worker=Executors.newSingleThreadExecutor();
 private final AtomicBoolean busy=new AtomicBoolean(false);
 private PyObject engine;
 private String exportText="",importTarget="targets";
 private String exportBundlePath="";
 private BroadcastReceiver wifiReceiver;
 @Override public void onCreate(Bundle state) {
  super.onCreate(state);
  getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
  if (!Python.isStarted()) Python.start(new AndroidPlatform(this));
  engine=Python.getInstance().getModule("mobile_backend");
  Bridge bridge=new Bridge();engine.callAttr("init",getFilesDir().getAbsolutePath(),bridge);
  web=new WebView(this);setContentView(web);
  web.getSettings().setJavaScriptEnabled(true);
  web.getSettings().setAllowFileAccess(true);
  web.getSettings().setAllowContentAccess(false);
  web.getSettings().setAllowFileAccessFromFileURLs(false);
  web.getSettings().setAllowUniversalAccessFromFileURLs(false);
  web.getSettings().setDomStorageEnabled(false);
  web.setWebViewClient(new WebViewClient() {
   @Override public boolean shouldOverrideUrlLoading(WebView view,WebResourceRequest r) {return true;}
   @Override public WebResourceResponse shouldInterceptRequest(WebView view,WebResourceRequest r) {
    if (!r.getUrl().toString().startsWith("file:///android_asset/"))
      return new WebResourceResponse("text/plain","UTF-8",new ByteArrayInputStream(new byte[0]));
    return null;
   }
  });
  web.addJavascriptInterface(bridge,"Native");
  web.loadUrl("file:///android_asset/index.html");
  wifiReceiver=new BroadcastReceiver(){@Override public void onReceive(Context c,Intent i){publishWifi(i.getBooleanExtra(WifiManager.EXTRA_RESULTS_UPDATED,false));}};
  if (Build.VERSION.SDK_INT>=33) registerReceiver(wifiReceiver,new IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION),Context.RECEIVER_EXPORTED);
  else registerReceiver(wifiReceiver,new IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION));
 }
 private void send(String kind,Object data) {
  try {JSONObject event=new JSONObject().put("kind",kind).put("data",data);post(event.toString());}
  catch (JSONException e){post("{\"kind\":\"error\",\"data\":\"Cannot encode result\"}");}
 }
 public void post(String json){runOnUiThread(()->{if(web!=null)web.evaluateJavascript("receive("+json+")",null);});}
 private void publishWifi(boolean fresh) {
  try {
   WifiManager wm=(WifiManager)getApplicationContext().getSystemService(WIFI_SERVICE);
   JSONArray rows=new JSONArray();
   for(ScanResult r:wm.getScanResults())rows.put(new JSONObject().put("ssid",r.SSID).put("bssid",r.BSSID).put("rssi",r.level).put("frequency",r.frequency).put("security",r.capabilities).put("timestamp",r.timestamp));
   send("wifi",new JSONObject().put("fresh",fresh).put("rows",rows));
  } catch(Exception e){send("error","Wi-Fi scan unavailable: "+e.getMessage()+". Grant Location permission and enable Location, then scan again.");}
 }
 public final class Bridge {
  @JavascriptInterface public void run(String json) {
   if(!busy.compareAndSet(false,true)){send("error","An operation is running. Stop it before starting another.");return;}
   worker.execute(()->{try{engine.callAttr("dispatch",json);}catch(Exception e){send("error",e.toString());send("done","Failed");}finally{busy.set(false);}});
  }
  @JavascriptInterface public void stop(){engine.callAttr("stop");}
  @JavascriptInterface public void post(String json){MainActivity.this.post(json);}
  public boolean approve(String host,String detail) {
   CountDownLatch latch=new CountDownLatch(1);AtomicBoolean accepted=new AtomicBoolean(false);
   runOnUiThread(()->{
    if(isFinishing()){latch.countDown();return;}
    new AlertDialog.Builder(MainActivity.this).setTitle(host).setMessage(detail)
      .setPositiveButton("Approve",(d,w)->{accepted.set(true);latch.countDown();})
      .setNegativeButton("Cancel",(d,w)->latch.countDown()).setOnCancelListener(d->latch.countDown()).show();
   });
   try{if(!latch.await(120,TimeUnit.SECONDS))return false;}catch(InterruptedException e){Thread.currentThread().interrupt();return false;}
   return accepted.get();
  }
  @JavascriptInterface public void wifi(){runOnUiThread(()->{
   if(checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)!=PackageManager.PERMISSION_GRANTED){requestPermissions(new String[]{Manifest.permission.ACCESS_FINE_LOCATION},10);return;}
   try {
    WifiManager wm=(WifiManager)getApplicationContext().getSystemService(WIFI_SERVICE);
    boolean started=wm.startScan();publishWifi(false);
    send("log",started?"Wi-Fi scan requested; showing cached readings until results arrive.":"Android did not start a new scan; cached readings shown. Scanning may be throttled.");
   }catch(Exception e){send("error",e.toString());}
  });}
  @JavascriptInterface public void dashboard(){
   try {
    ConnectivityManager cm=(ConnectivityManager)getSystemService(CONNECTIVITY_SERVICE);
    LinkProperties lp=cm.getLinkProperties(cm.getActiveNetwork());
    send("report",lp==null?"No active network":lp.toString());
   }catch(Exception e){send("error",e.toString());}
  }
  @JavascriptInterface public void importFile(String target){importTarget=target;runOnUiThread(()->{
   Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE);startActivityForResult(i,11);
  });}
  @JavascriptInterface public void export(String text){exportText=text;runOnUiThread(()->{
   Intent i=new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("text/plain").addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_TITLE,"ITTools_Report.txt");startActivityForResult(i,12);
  });}
  @JavascriptInterface public void exportBundle(){
   if(!busy.compareAndSet(false,true)){send("error","Wait for the current operation to finish before exporting reports.");return;}
   worker.execute(()->{try{
    exportBundlePath=engine.callAttr("bundle").toString();
    runOnUiThread(()->startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("application/zip").addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_TITLE,"ITTools_Reports.zip"),13));
   }catch(Exception e){send("error",e.toString());}finally{busy.set(false);}});
  }
  @JavascriptInterface public void share(String text){runOnUiThread(()->startActivity(Intent.createChooser(new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_SUBJECT,"IT Tools report").putExtra(Intent.EXTRA_TEXT,text),"Share report")));}
 }
 @Override protected void onActivityResult(int request,int result,Intent data){
  super.onActivityResult(request,result,data);
  if(result!=RESULT_OK||data==null||data.getData()==null)return;
  try {
   if(request==11){
    try(InputStream in=getContentResolver().openInputStream(data.getData());ByteArrayOutputStream out=new ByteArrayOutputStream()){
     byte[] buf=new byte[8192];int n,total=0;
     while((n=in.read(buf))!=-1){total+=n;if(total>2*1024*1024)throw new IOException("List exceeds 2 MB");out.write(buf,0,n);}
     send("import",new JSONObject().put("target",importTarget).put("text",out.toString("UTF-8")));
    }
   } else if(request==13){
    try(InputStream in=new FileInputStream(exportBundlePath);OutputStream out=getContentResolver().openOutputStream(data.getData())){
     byte[] buf=new byte[8192];int n;while((n=in.read(buf))!=-1)out.write(buf,0,n);
    }send("log","All report files exported as ZIP.");
   } else if(request==12){try(OutputStream out=getContentResolver().openOutputStream(data.getData())){out.write(exportText.getBytes(StandardCharsets.UTF_8));}send("log","Report exported.");}
  }catch(Exception e){send("error",e.toString());}
 }
 @Override protected void onDestroy(){
  if(engine!=null)engine.callAttr("stop");
  if(wifiReceiver!=null)unregisterReceiver(wifiReceiver);
  worker.shutdownNow();if(web!=null){web.removeJavascriptInterface("Native");web.destroy();web=null;}super.onDestroy();
 }
}
