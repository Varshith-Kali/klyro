import fs from "node:fs";
import path from "node:path";
import express, {type Express} from "express";

/** Mount after the API so an unavailable API or asset cannot return an HTML success. */
export function mountProductionUi(app:Express,directory:string){
  const index=path.join(directory,"index.html");
  if(!fs.existsSync(index))throw new Error("Production UI is missing. Build the frontend first.");

  app.use("/api",(_req,res)=>{res.status(404).json({error:"API route not found."});});
  app.use(express.static(directory,{index:false,redirect:false}));
  app.get("/{*path}",(req,res,next)=>{
    if(req.path.startsWith("/assets/")||req.path.startsWith("/src/assets/")||path.posix.extname(req.path)||!req.accepts("html"))return next();
    res.setHeader("Cache-Control","no-cache");
    res.sendFile(index);
  });
}
