const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const FileStore = require('session-file-store')(session);
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const ROOT = __dirname;
const PUBLIC = path.join(ROOT, 'public');
const DATA_FILE = path.join(ROOT, 'data.json');
const UPLOADS = path.join(PUBLIC, 'uploads');
const PORT = Number(process.env.PORT || 3000);
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;

if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 12 || !SESSION_SECRET || SESSION_SECRET.length < 32) {
  console.error('Set ADMIN_PASSWORD (12+ chars) and SESSION_SECRET (32+ chars) before starting.');
  process.exit(1);
}
fs.mkdirSync(UPLOADS, {recursive:true});
fs.mkdirSync(path.join(ROOT,'sessions'), {recursive:true});
const ADMIN_PASSWORD_HASH = bcrypt.hashSync(ADMIN_PASSWORD, 12);

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:'1mb'}));
app.use(express.urlencoded({extended:false}));
app.use(session({
  name:'rawda.sid',
  secret:SESSION_SECRET,
  store:new FileStore({path:path.join(ROOT,'sessions'),ttl:8*60*60,retries:0}),
  resave:false,
  saveUninitialized:false,
  cookie:{httpOnly:true,sameSite:'strict',secure:process.env.NODE_ENV==='production',maxAge:8*60*60*1000}
}));

function readData(){return JSON.parse(fs.readFileSync(DATA_FILE,'utf8'));}
function writeData(data){
  const tmp=DATA_FILE+'.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data,null,2), {encoding:'utf8',mode:0o600});
  fs.renameSync(tmp,DATA_FILE);
}
function auth(req,res,next){if(req.session && req.session.admin===true)return next();return res.status(401).json({error:'يلزم تسجيل الدخول'});}
function cleanText(v,max=1600){return String(v??'').trim().slice(0,max);}
function cleanProduct(body,old={}){
  const name=cleanText(body.name,120), category=cleanText(body.category||'عطور',60);
  const price=Number(body.price), stock=Number(body.stock);
  if(!name)throw new Error('اسم العطر مطلوب');
  if(!Number.isFinite(price)||price<0||price>10000000)throw new Error('السعر غير صحيح');
  if(!Number.isInteger(stock)||stock<0||stock>1000000)throw new Error('الكمية يجب أن تكون رقماً صحيحاً غير سالب');
  const images=Array.isArray(old.images)?old.images.slice():[];
  if(body.image && typeof body.image==='string' && body.image.startsWith('/uploads/')) images.splice(0,1,body.image);
  return {id:old.id||crypto.randomUUID(),name,category,price,stock,desc:cleanText(body.desc,1200),images};
}
const storage=multer.diskStorage({
  destination:(req,file,cb)=>cb(null,UPLOADS),
  filename:(req,file,cb)=>cb(null,crypto.randomBytes(16).toString('hex')+path.extname(file.originalname).toLowerCase())
});
const upload=multer({
  storage,
  limits:{fileSize:5*1024*1024,files:1},
  fileFilter:(req,file,cb)=>{
    const ok=['image/jpeg','image/png','image/webp'].includes(file.mimetype);
    cb(ok?null:new Error('يسمح فقط بصور JPG وPNG وWEBP'),ok);
  }
});

app.get('/api/products',(req,res)=>{
  const d=readData();
  res.set('Cache-Control','no-store');
  res.json(d);
});
app.get('/api/admin/session',(req,res)=>res.json({authenticated:req.session?.admin===true,user:req.session?.adminUser||null}));
const loginLimiter=rateLimit({windowMs:15*60*1000,limit:8,standardHeaders:true,legacyHeaders:false,message:{error:'محاولات كثيرة. حاول بعد 15 دقيقة.'}});
app.post('/api/admin/login',loginLimiter,async(req,res)=>{
  const username=cleanText(req.body.username,80);
  const password=String(req.body.password||'');
  const userOk=crypto.timingSafeEqual(Buffer.from(username.padEnd(80,' ').slice(0,80)),Buffer.from(ADMIN_USER.padEnd(80,' ').slice(0,80)));
  const passOk=await bcrypt.compare(password,ADMIN_PASSWORD_HASH);
  if(!userOk||!passOk)return res.status(401).json({error:'اسم المستخدم أو كلمة المرور غير صحيحة'});
  req.session.regenerate(err=>{
    if(err)return res.status(500).json({error:'تعذر إنشاء الجلسة'});
    req.session.admin=true;req.session.adminUser=username;
    res.json({ok:true});
  });
});
app.post('/api/admin/logout',auth,(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get('/api/admin/products',auth,(req,res)=>res.json(readData().products||[]));
app.post('/api/admin/upload',auth,upload.single('image'),(req,res)=>{
  if(!req.file)return res.status(400).json({error:'اختر صورة أولاً'});
  res.json({url:'/uploads/'+req.file.filename});
});
app.post('/api/admin/products',auth,(req,res)=>{
  try{const d=readData();const p=cleanProduct(req.body);if(req.body.image)p.images=[cleanText(req.body.image,240)];d.products.unshift(p);writeData(d);res.status(201).json(p);}
  catch(e){res.status(400).json({error:e.message||'بيانات غير صحيحة'});}
});
app.put('/api/admin/products/:id',auth,(req,res)=>{
  try{
    const d=readData(),i=d.products.findIndex(p=>String(p.id)===String(req.params.id));
    if(i<0)return res.status(404).json({error:'المنتج غير موجود'});
    const old=d.products[i],p=cleanProduct(req.body,old);
    if(req.body.image)p.images=[cleanText(req.body.image,240)];
    d.products[i]=p;writeData(d);res.json(p);
  }catch(e){res.status(400).json({error:e.message||'بيانات غير صحيحة'});}
});
app.delete('/api/admin/products/:id',auth,(req,res)=>{
  const d=readData(),before=d.products.length;
  d.products=d.products.filter(p=>String(p.id)!==String(req.params.id));
  if(d.products.length===before)return res.status(404).json({error:'المنتج غير موجود'});
  writeData(d);res.json({ok:true});
});
app.get('/admin',(req,res)=>res.sendFile(path.join(PUBLIC,'admin.html')));
app.use('/uploads',express.static(UPLOADS,{maxAge:'30d',immutable:true}));
app.use(express.static(PUBLIC,{index:'index.html'}));
app.use((err,req,res,next)=>{
  if(err instanceof multer.MulterError)return res.status(400).json({error:'الصورة أكبر من الحد المسموح (5MB)'});
  if(err)return res.status(400).json({error:err.message||'حدث خطأ'});
  next();
});
app.listen(PORT,()=>console.log(`Rawdat Alotour running on http://localhost:${PORT}`));
