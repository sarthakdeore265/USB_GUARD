DEPLOY TO VERCEL (about 2 minutes, free account)

Option A - drag and drop (no tools needed)
  1. Go to https://vercel.com/new and sign in.
  2. Choose "Deploy a template" is NOT needed - scroll to the bottom and use the upload / drag-and-drop area,
     or push this folder to a GitHub repo and click "Import".
  3. Framework preset: "Other".  Build command: leave empty.  Output directory: leave empty.
  4. Click Deploy. Your link will look like  https://usb-guard-yourname.vercel.app

Option B - command line
  npm i -g vercel
  cd vercel_deploy
  vercel --prod

The site is one static file (index.html). Type your name in the box at the top right of the page;
it shows as "Presented by <name>" and is printed on the downloaded audit report.
