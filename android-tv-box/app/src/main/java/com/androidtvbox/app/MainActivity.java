package com.androidtvbox.app;

import android.app.Activity;
import android.os.Bundle;
import android.content.Intent;
import android.net.Uri;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.view.View;
import android.view.KeyEvent;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

public class MainActivity extends Activity {
    final int BG=Color.rgb(8,13,24), PANEL=Color.rgb(20,31,49), BLUE=Color.rgb(56,189,248);
    static class Item {
        String title,sub,pkg,url,icon;
        Item(String t,String s,String p,String u,String i){title=t;sub=s;pkg=p;url=u;icon=i;}
    }
    int dp(float v){return (int)(v*getResources().getDisplayMetrics().density+.5f);}
    GradientDrawable bg(int c,int stroke){GradientDrawable d=new GradientDrawable();d.setColor(c);d.setCornerRadius(dp(14));if(stroke!=0)d.setStroke(dp(2),stroke);return d;}
    TextView label(String s,int size,int color,boolean bold){TextView t=new TextView(this);t.setText(s);t.setTextSize(size);t.setTextColor(color);if(bold)t.setTypeface(Typeface.DEFAULT,Typeface.BOLD);return t;}
    @Override public void onCreate(Bundle b){super.onCreate(b);getWindow().getDecorView().setSystemUiVisibility(4|2|4096);home();}
    void home(){
        ScrollView sc=new ScrollView(this);LinearLayout page=new LinearLayout(this);page.setOrientation(1);page.setPadding(dp(32),dp(22),dp(32),dp(30));page.setBackgroundColor(BG);sc.addView(page);setContentView(sc);
        LinearLayout head=new LinearLayout(this);head.setGravity(Gravity.CENTER_VERTICAL);head.addView(label("ANDROID TV BOX",28,Color.WHITE,true),new LinearLayout.LayoutParams(0,-2,1));head.addView(label("YOUR FREE TV HUB",12,BLUE,true));page.addView(head);
        TextView intro=label("Movies, live channels and more — all in one place.",16,Color.LTGRAY,false);LinearLayout.LayoutParams m=new LinearLayout.LayoutParams(-1,-2);m.topMargin=dp(10);m.bottomMargin=dp(20);page.addView(intro,m);
        LinearLayout hero=new LinearLayout(this);hero.setOrientation(1);hero.setPadding(dp(20),dp(18),dp(20),dp(18));hero.setBackground(bg(Color.rgb(17,43,68),BLUE));hero.addView(label("WELCOME TO YOUR BIG SCREEN",22,Color.WHITE,true));hero.addView(label("Choose a service below. Install its official app for the best experience.",14,Color.WHITE,false));LinearLayout.LayoutParams hm=new LinearLayout.LayoutParams(-1,-2);hm.bottomMargin=dp(22);page.addView(hero,hm);
        section(page,"FREE STREAMING SERVICES",new Item[]{
            new Item("Pluto TV","Live channels & movies","tv.pluto.android","https://pluto.tv/","▶"),
            new Item("Tubi","Free movies & television","com.tubitv","https://tubitv.com/","T"),
            new Item("Plex","Free movies & live TV","com.plexapp.android","https://www.plex.tv/watch-free/","P"),
            new Item("Xumo Play","Free live and on-demand TV","com.xumo.xumo","https://play.xumo.com/","X"),
            new Item("Sling Freestream","Free live channels","com.sling","https://www.sling.com/freestream","S")});
        section(page,"MORE TO EXPLORE",new Item[]{
            new Item("Free Movies","Browse free movie services","","https://www.google.com/search?q=legal+free+movies+streaming","🎬"),
            new Item("Free Live TV","Discover free channels","","https://www.google.com/search?q=free+live+tv+streaming+official","📡"),
            new Item("Help & Setup","Streaming app setup","","https://support.google.com/googleplay/","?")});
        page.addView(label("Version 1.0 • Internet connection required",11,Color.GRAY,false));
    }
    void section(LinearLayout page,String title,Item[] items){
        TextView h=label(title,15,BLUE,true);LinearLayout.LayoutParams hp=new LinearLayout.LayoutParams(-1,-2);hp.bottomMargin=dp(10);page.addView(h,hp);
        LinearLayout row=new LinearLayout(this);row.setOrientation(0);
        for(Item it:items){
            LinearLayout c=new LinearLayout(this);c.setOrientation(1);c.setGravity(Gravity.CENTER_VERTICAL);c.setPadding(dp(14),dp(12),dp(12),dp(12));c.setBackground(bg(PANEL,Color.rgb(48,67,91)));c.setFocusable(true);c.setClickable(true);
            c.addView(label(it.icon,24,BLUE,true));TextView n=label(it.title,15,Color.WHITE,true);LinearLayout.LayoutParams np=new LinearLayout.LayoutParams(-1,-2);np.topMargin=dp(6);c.addView(n,np);
            TextView s=label(it.sub,11,Color.LTGRAY,false);LinearLayout.LayoutParams sp=new LinearLayout.LayoutParams(-1,-2);sp.topMargin=dp(4);c.addView(s,sp);
            c.setOnFocusChangeListener((v,f)->v.setBackground(bg(f?Color.rgb(28,57,83):PANEL,f?BLUE:Color.rgb(48,67,91))));c.setOnClickListener(v->open(it));
            LinearLayout.LayoutParams cp=new LinearLayout.LayoutParams(dp(185),dp(128));cp.rightMargin=dp(12);row.addView(c,cp);
        }
        android.widget.HorizontalScrollView hsv=new android.widget.HorizontalScrollView(this);hsv.setHorizontalScrollBarEnabled(false);hsv.addView(row);LinearLayout.LayoutParams rp=new LinearLayout.LayoutParams(-1,-2);rp.bottomMargin=dp(22);page.addView(hsv,rp);
    }
    void open(Item it){
        if(!it.pkg.isEmpty()){Intent a=getPackageManager().getLaunchIntentForPackage(it.pkg);if(a!=null){try{startActivity(a);return;}catch(Exception ignored){}}Toast.makeText(this,it.title+" isn't installed; opening its website.",Toast.LENGTH_LONG).show();}
        try{startActivity(new Intent(Intent.ACTION_VIEW,Uri.parse(it.url)));}catch(Exception e){Toast.makeText(this,"No browser available.",Toast.LENGTH_LONG).show();}
    }
    @Override public boolean onKeyDown(int k,KeyEvent e){if(k==KeyEvent.KEYCODE_BACK){moveTaskToBack(true);return true;}return super.onKeyDown(k,e);}
}
