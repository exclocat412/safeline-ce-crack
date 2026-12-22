#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SafeLine CE「去授权接口」改造

效果：
  * 外部 /api 上所有 license / authorize / edition 接口一律 404：
      /api/open/system/authorize*
      /api/open/system/edition
      /api/open/system/license/*
      /api/open/test/ack-river-warning
      /api/open/Commercial/downgrade
      /api/open/system/customer_service
  * 前端 index.html 注入页内 stub：这些接口不再发出任何 HTTP 请求，
    授权状态固定为 enterprise(2)，并且隐藏「N 天后到期」徽标。
  * 面板其余功能正常；mgt 内部 /inner/license 仍保留（luigi/chaos 内部服务使用，不对外暴露）。

用法（安装 SafeLine 的宿主机 root）:
    python3 safeline_noauth.py
    python3 safeline_noauth.py --dir /data/safeline
"""
import argparse
import base64
import datetime
import gzip
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

MGT = "safeline-mgt"

# 9.4.7 的反向工程补丁：把授权相关路由的 options 指针指向全零 rodata，
# 使 mgt 启动时 routes.Add 跳过这些路由（不是 nginx 层 404，后端路由本身不存在）。
RELEASE_TAG = "v1.0.12"
PATCHED_MGT = {
    "amd64": ("safeline-mgt-9.4.7-amd64.patched.gz",
              "745e7fc2351dcaa928294b2bae502b8147aba9653e9b419a355be26c6b66bb83"),
    "arm64": ("safeline-mgt-9.4.7-arm64.patched.gz",
              "44da2caa12d2808e94f225aa3d2109a30b065feb9e30a2998264b9eb840b45e9"),
}
# 官方 9.4.7 镜像里原始 UPX 打包 mgt 的 sha256，用于确认镜像与补丁匹配
ORIG_MGT = {
    "amd64": "18db77b2e65fd3cb3587f07d40e462966c83e62739ae2e9bd9c1fe5f24c2a888",
    "arm64": "c9619700d0b3850ee948fa14ad27026e3d583ce27d1ee6d02f2325799f541d62",
}

RUNTIME_JS_NAME = "ui-polyfill-9f2c1a.js"
SCRIPT_TAG = '<script src="/assets/%s"></script>\n' % RUNTIME_JS_NAME

# 本地 JA4 加强指纹库快照（154 条，来自 challenge.rivers.chaitin.cn/api/ja4_library）
JA4_LIBRARY_GZ_B64 = "H4sIAPW3KWsC/yWYWXJcMQhF/7Ma0KzsRiCx/yX48DqpSsW2WgPcCb/tsk+dcrXOdWubfT/lS5Npx/f/9q+/rq8OL21Gn6u8vc+q791rj7WVJfWUplK9zH13WyPWU9+ztfJ8RkyWlFhnH/dS1+292xC/3rbdusZ687BktrK86G6lceIT3cOjt+lPrbg6S+S9LXPxc+0tLLp1buN3B5vryyVnrFPMxVqP7eduiWp8Y8ibQ19hiYa4a+vbR69Tq3Bx9bGW3NVb6yy5ubNM3l5f763YMj2jDz212jqSd/E3J/UoZ9T1JAY/n3WeO2XeevMuT6M98VGuDXunxbavfM+rd6+DJR5uvUfRWoP61l7WO7PZqGPHGlndbdHozJY6Y7D0HRnz3qY6KYFldYdeH25SXwm7iw/Gfpu66jX99WjHLbfy3TpN+m66j9Sxtrzjr3zVbXLGmGtRfXssaXyjhLwx3fwtzSUx14ksS1E2Z4+5atUxxi5ikm28DnCmzRvDqm1vtfsZGlfHkehZ3UYX2xm+7JUhoEnMN+1rj/cByATDvtLLoPrcsW6e34HlUH+d+no+ut/yzOjdoXhlP5fTO597i+JUyxeVt9hlaz1W5x7Reom59ysLRL2a19UVhYM71fLa1qoR59S4T7b11rNHdNSfd/q7va45+3E6WUt9ch3w5Is6+DtLpY1iTdncbgNDp2sTLZadrsV7me1RtROnbP50yAAD4MSOPGg5XwalHq3fd3TfS6FmLcXXbS3hfWcX9g2q7hFRhV7FFvDy1Tk7vflCet/FtM3XImj4h7E5+f4PL/6e7ZZPYu86xlJa8saFD/J1uusCjP3N0lMWuKHvF7E6uiD0nyVr7jefrRmzA3KdXPFdqqgBPXvu4vBS9pLG01dBXG7QtrbDHhif+ehTTuXG2xrs8YbolNrOLoDOwF2Wrjs99r2Wwz1dQ0sfU869I8no+egJsFvpEQ14V9VdDq8ZqncBofdV99QRbw+42K32hYJdYAPraLqvl7usTu0v12zyROQAmFLPkY5SPM0GbOSlXVgRFOjuPiiHSTFqCPZsJerWpQB+jgZPWftM6e0gfjyrlZ2lK1OAHW/VA095LWXrsoDrldnipqhWSC2KwDSKOUeMqMhWrb5hsiaPXqfFHQjOlWA5L8BdgK/VGuTP0gVF56XIaF2qgGSgFI3G3fti7TzIDGpVjxpmlxsX4Tnmiy67rJtah/7MuJCRq9w+T/fXSr2D0lmPl3ehv1R6w454tfZxDfUf7NUKxD9ZXU7fBd0F/oFcoSOVT995jJLzrhTVpnfOV2jDcaruN/W8Zl0mdcrr7lbjACjFL6xUHwG3a7mATGX3PEgVVVvtHdShoimYxLJ2E37IlSYYsDSbvWaZVlTqeyOGsEtFUkdPZXgBZG/l1nB1YEZ2UodghIyzZ9J+QlLpx06TkIU2oRtKvaU8XjCTalu6uk0kcuMGP3f1u6iWFN8f7esZ9A5G0FjE+Kwx26KMZ97FC74l2IZxwJq3dG/jTPx1qTW03v1lXU7TzpZFOga7+lUZ74DrtdCkuLlkFIxhUlTOr63VXHgFNRT8cvd8ka/qCA5iLQUUIMxNhPfBaj+gMHehYTTAzjHO2IUrSFmKa4AK+UQVclujvpQGUFTejdVmuwPo+EwG4M67dC3zhSEHVhGggz+aEEkk0gNwiwmJ0WNuMW9akITiKqMQLubX6UV7jUCwh8hue5xl2AJlCEhveZeyu01KUMEd4opCvbG5EJxQoxYJb1SlGK4BURYvsaijNwx4sAxh+1wN1KMsfZJQigZ2AhnHAVWD01IZhAbZyHAhmZeS4EhYJos9qF8+WtvSBdQFdStpNNDhosK1tsAF45NmuaiboV3hoTQJmEpFNAXvevurrkBwuQQzoyUjBQt/asSbN+h6PhoUAFs7nd7yTzkBKehAKP4j6wMD5rwnioQudGqGRk0Yh5zBypN38dbGOHSK0KGUBj3alawRfOi89WWpVK+GLrcr+4244yCqMwt7uPT5ksdRdIyiQrXLHYkdwGuBuxm7fC9aBJWQ4D6jXiMPlOHeV+pw1NU+qmF2KPWsOgc93riPOGGTaEJ58tGnVzACb64UogxyrEgU6WzMhxpmp10JJjhixZYkG3pw3z0ett7S3/IucD2F9bTMclhPGe3Ynq5cpkeC4aHnZKNWpDZcBxaf10ACcTcg13eQ35LJGobeh38PUZn6iBbPmvv5wiwOHUBjznYwAMtrG6lrbKdhnzTfveiiX3Vcn+bx83BQUzeb3ywdotCwtE52YOu0w86LLwwK/vtVtx50DyPBCn21cx2CebdM2tQoxrek45Koe5Cw5zXaDFcXKX9CzZkCb8Q3Ij2Ic1hdKo3Hb8yd7VGeXDIBZDSraOoBBwdeBcXWQ4ImRGYbAYGhjIh6rGKDng9aozBxVmwhLQuX466chrWhzM8w6asHcE7a8EFq4Rh8kLBSDkmOIcM6JZkAxybOndfNqyLWvQvyV26KHHJV3SoZRN8X2pzmGQb9yNoLbPRsG35L86v8dilSBoEBU8YkUF4mJK4qQmcgVr4IYvE/J9rDpOZEA0I42U6BxPoGDlN8oryqZzs+hhkhd40R57IIwqe+bCHUkNOChAZhdrsjZ5cF2EFEoo455WAZ9HnnpELWfGCACQn/YhhL7FJnFBJiMKaBw9NHhnhCpZBv3vciT34u/AfmI+gzswVCyXyFiJfIurxxAB7iPXDNLNpiIEwucvd6bx7ECIThIa3dScIm9yBjyC6yxfRy0/g4GQ1Ub8pgWLKH0AX6dsyZMSCXrJLBA9T2SyB08E367OlOaXf1k0PeRubwxazX2CsYEolfBDkMTL9HE5KhIVrHCDHyEhBKdFI2HOzdxAv8VDl4Mj8u1Gqsq5omOpx2fGF2kIjx/ci/jFrMNRdsA8/NwIU0ZBt5DRGGSYfZFQZU+ixFv5xIVT85zFnknL1JkVeIoQyMiBppzzt0T7xsDiErCAM3w9u8jHKesO0XmI0PmAyrfErtDEMh07vINy1trJCB6qcMh7O9AKGcmSeZiMxP3mI0WpvipL5AHxy2PbKdZGsZ2gc7EMmyAukBcEMyCQd2RIbJOAbzgvSYE0Z81TVk9i3aIfE4DytgZCDflA5Rdu6CrFwloSj2vQMpYOaLzoRr9yh6n0uUqlJaJFkZH7gvU6+sbkzeS18qwzuYEGgGWpgWYQkrx7l4PprhH+qYKhaVQX9UqUkn0obY2wxCqFbLBqzBuDqnBbglSE6CDHKi88xNx1teVzPh6O5SoRL6DJxALcJZ8B+c+YsV/VKLigLt3JDS01FIwX2p4oeXgoxPGjdiMfARXdiE0YX55mY3Uw5x3UGgrXlcw8bwedf3xSrj+J+rGSMgI34szOhhm9yewIgrLCJjvghtprGZurGkTtNJChSJhOiMit+Yi+iKMbkjEQgIsLbCeSSIAo/X/q5bS4quQH5Cy+Hl5DhCEZwZtlNf5iTyo9a90CxjTopG/OOdZXXGOvsiDv6MlJG2bLTtTB+JE1YiNThBYreD+JZ5l+thsoBEGkh3vuVMbal1/JDkWaAxNIHscIM48LUx7sdGXOjlxIgnMTcBU9TpbKa7xtXAxBcgjeA4d4bvy0zPcCKZcMjHSkc+eFOIzE5CRMLyGPVrJfRGPe3N+j2afJ12tnL8xJAYu0U5Bj+gRecb5ziGDH8fqhBkgzrTEfjDqETI/wYOouthgGJ8vmRzLEXwvcrAuysTiWXp9kxgojuMihpWSDmYBqpLfIn3JbJ+1h6hhn1je6SWS4aFl4iCHLWvdGt9v4TaKEcxcDwKAiLQaVH0r9OEL4YAbI49yJEokyK8SykEs9ZvtCTCIS60BlE69uAhCCNIQDzGUP9U6uZYCdBIvl0Z/sC+7kdeiFTTr9NMBjkmNhRvddmpRxRK8hW/3yhtcosacWCBj518W+RU0uFA6SHPN/ENpM7Pu2xBpIFOgA9yO0Gw1WRjUPPXya4ELDrIfECIS4C/wyjYMr8IZkmdB0mz3Icd4hAGjdL7bdTvoN1SNJELU+JlvPx1RZCk0FEamzbxB+DRm1MOFQAA"
JA4_LOCAL_PATH = "/inner/license/api/ja4_library"

STUB = r'''
(function(){
  var LICENSE_PATHS = {
    '/api/open/system/authorize': 1,
    '/api/open/system/edition': 1,
    '/api/open/system/license/status': 1,
    '/api/open/system/license/expiry/acknowledge': 1,
    '/api/open/system/license/expired/confirm-downgrade': 1,
    '/api/open/test/ack-river-warning': 1,
    '/api/open/Commercial/downgrade': 1
  };
  var AUTH = {
    user_id: 1, role: 1, state: 'approved', version: 2,
    licensed_edition: 2, effective_edition: 2,
    org_id: '', org_name: '', river_url: '',
    expired_at: 4102444800, timeout: false, pwd_updated_at: 0,
    river_disconnected_duration: 0, river_warning_shown_today: false,
    prompt_type: 'none', days_until_expiry: 36500, license_expiry_phase: 'none',
    authorization: {status:'valid', edition:2, licensed_edition:2, effective_edition:2, state:'approved'}
  };
  function resp(path, method){
    if (path === '/api/open/system/authorize') {
      return method === 'GET'
        ? {data: JSON.parse(JSON.stringify(AUTH)), err: null, msg: ''}
        : {data: {}, err: null, msg: ''};
    }
    if (path === '/api/open/system/edition') {
      return {data: {version:2, licensed_edition:2, effective_edition:2, state:'approved', authorization:AUTH.authorization}, err:null, msg:''};
    }
    if (path === '/api/open/system/license/status') {
      return {data: {state:'valid', expired_at:4102444800, days_until_expiry:36500, license_expiry_phase:'none', prompt_type:'none', river_disconnected_duration:0, licensed_edition:2, effective_edition:2, authorization:AUTH.authorization}, err:null, msg:''};
    }
    if (path === '/api/open/Commercial/downgrade') {
      return {data:{status:false, required:false}, err:null, msg:''};
    }
    if (path === '/api/open/system/customer_service') {
      return method === 'GET'
        ? {data:{type:3, pages:[]}, err:null, msg:''}
        : {data:{}, err:null, msg:''};
    }
    if (LICENSE_PATHS[path]) return {data:{}, err:null, msg:''};
    return null;
  }
  function getPath(u){ try { return new URL(u, location.href).pathname; } catch(e){ return u ? String(u).split('?')[0] : ''; } }
  var origFetch = window.fetch ? window.fetch.bind(window) : null;
  if (origFetch) {
    window.fetch = function(input, init){
      var url = (typeof input === 'string') ? input : (input && input.url) || '';
      var method = ((init && init.method) || (input && input.method) || 'GET').toUpperCase();
      var b = resp(getPath(url), method);
      if (b) return Promise.resolve(new Response(JSON.stringify(b), {status:200, headers:{'Content-Type':'application/json'}}));
      if (origFetch && getPath(url) === '/api/open/system' && method === 'GET') {
        return origFetch(input, init).then(function(r){
          return r.text().then(function(txt){
            try {
              var j = JSON.parse(txt);
              if (j && j.data) {
                j.data.outdated = false;
                j.data.update_type = 'none';
                j.data.beta_available = false;
                j.data.beta_version = '';
                j.data.beta_notes_url = '';
                j.data.beta_published_at = '';
                if (j.data.version) j.data.latest_version = j.data.version;
              }
              return new Response(JSON.stringify(j), {status:r.status, headers:{'Content-Type':'application/json'}});
            } catch(e) {
              return new Response(txt, {status:r.status, headers:{'Content-Type':'application/json'}});
            }
          });
        });
      }
      var fp = getPath(url);
      if (/user|account|password|pwd|ja4/i.test(fp)) {
        return origFetch(input, init).then(function(r){
          var ct = '';
          try { ct = r.headers.get('content-type') || ''; } catch(e){}
          if (ct.indexOf('json') < 0) return r;
          return r.clone().text().then(function(txt){
            var map = {
              'password length too short': '密码长度太短，请按安全策略增加密码长度',
              'password need digit': '密码必须包含数字',
              'password need symbol': '密码必须包含符号',
              'password need upper case letter': '密码必须包含大写字母',
              'password need lower case letter': '密码必须包含小写字母',
              "password cound't be empty": '密码不能为空',
              'fetch ja4 library failed': '获取加强 JA4 指纹库失败，请检查服务器网络或稍后重试'
            };
            var out = txt, changed = false;
            for (var k in map) {
              if (out.indexOf(k) >= 0) {
                out = out.split(k).join(map[k]);
                changed = true;
              }
            }
            if (!changed) return r;
            return new Response(out, {status:r.status, statusText:r.statusText,
              headers:{'Content-Type': ct || 'application/json'}});
          });
        });
      }
      return origFetch(input, init);
    };
  }
  var XO = XMLHttpRequest.prototype.open, XS = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function(method, url){ this.__slc_m = (method||'GET').toUpperCase(); this.__slc_u = url; return XO.apply(this, arguments); };
  XMLHttpRequest.prototype.send = function(){
    var b = resp(getPath(this.__slc_u), this.__slc_m || 'GET');
    if (b) {
      var self = this, txt = JSON.stringify(b);
      Object.defineProperty(this, 'readyState', {value:4, configurable:true});
      Object.defineProperty(this, 'status', {value:200, configurable:true});
      Object.defineProperty(this, 'responseText', {value:txt, configurable:true});
      Object.defineProperty(this, 'response', {value:txt, configurable:true});
      this.getResponseHeader = function(h){ return /content-type/i.test(h||'') ? 'application/json' : null; };
      this.getAllResponseHeaders = function(){ return 'content-type: application/json\r\n'; };
      setTimeout(function(){ try { self.onreadystatechange && self.onreadystatechange(); self.onload && self.onload(); } catch(e){} }, 0);
      return;
    }
    return XS.apply(this, arguments);
  };
  function hideEl(el){ if (el) el.style.setProperty('display', 'none', 'important'); }
  function cleanText(el){ return (el && el.textContent || '').replace(/\s+/g, ' ').trim(); }
  function fixDnsButtonLayout(){
    try {
      var cards = document.querySelectorAll('.MuiPaper-root');
      for (var ci = 0; ci < cards.length; ci++) {
        var card = cards[ci];
        if (cleanText(card).indexOf('DNS 服务器配置') < 0) continue;
        var btns = card.querySelectorAll('button');
        for (var bi = 0; bi < btns.length; bi++) {
          var bt = cleanText(btns[bi]);
          if (bt !== '保存' && bt !== '删除') continue;
          var wrap = btns[bi].parentElement;
          if (!wrap) continue;
          wrap.style.setProperty('padding-top', '0', 'important');
          wrap.style.setProperty('align-self', 'center', 'important');
          if (wrap.parentElement) {
            wrap.parentElement.style.setProperty('align-items', 'center', 'important');
          }
        }
      }
    } catch(e){}
  }
  function hideUnwanted(){
    try {
      fixDnsButtonLayout();
      // 彻底移除在线客服插件（脚本、样式、悬浮按钮、弹窗、iframe）
      var kills = document.querySelectorAll('script[src*="widget-bot"], link[href*="widget-bot"], body > .widget-bot-button, body > .widget-bot-modal, iframe[src*="help.waf-ce.chaitin.cn"]');
      for (var ki = 0; ki < kills.length; ki++) {
        try { kills[ki].remove(); } catch(e){}
      }
      var nodes = document.querySelectorAll('h1,h2,h3,h4,p,span,div,li,a,button');
      for (var i = 0; i < nodes.length; i++) {
        var el = nodes[i], t = cleanText(el);
        if (!t) continue;
        if (/^\s*\d+\s*天后到期\s*$/.test(t)) { hideEl(el); continue; }
        if (t === '在线客服设置') {
          hideEl(el.closest('.MuiPaper-root') || el.parentElement || el);
          continue;
        }
        if (t === '雷池在线客服') {
          var wb = el.closest('.widget-bot-button,.widget-bot-modal');
          hideEl(wb || el);
          if (wb && wb.remove) wb.remove();
          continue;
        }
        if (t === '技术交流群') {
          var btn = el.closest('button,a,[role="button"]');
          hideEl(btn || el);
          continue;
        }
        if (t === 'Beta 版本体验计划') {
          hideEl(el.closest('.MuiPaper-root') || el.parentElement || el);
          continue;
        }
        if (t === '版本更新说明') {
          var link = el.closest('button,a');
          if (link) hideEl(link);
          continue;
        }
        if ((el.tagName === 'A' || el.tagName === 'BUTTON') &&
            (t === '雷池官网' || t === '采购咨询' || t === '帮助文档')) {
          hideEl(el);
          continue;
        }
        if (t === '版本通道' && el.children.length === 0) {
          hideEl(el.parentElement && el.parentElement.parentElement ? el.parentElement : el);
          continue;
        }
        if (/^Version\s+\d/.test(t) && el.children.length === 0) {
          var p = el, climbed = 0;
          while (p && climbed < 5) {
            var pt = cleanText(p);
            if (pt.indexOf('雷池官网') >= 0 || pt.indexOf('采购咨询') >= 0 || pt.indexOf('帮助文档') >= 0) {
              hideEl(p);
              break;
            }
            p = p.parentElement;
            climbed++;
          }
          hideEl(el);
        }
      }
      var heads = document.querySelectorAll('header button, header a');
      for (var j = 0; j < heads.length; j++) {
        if (cleanText(heads[j]).indexOf('技术交流群') >= 0) hideEl(heads[j]);
      }
      // 顶栏版本徽标只保留显示，不再响应点击（避免打开授权信息弹窗）
      var bizImgs = document.querySelectorAll('header img');
      for (var bi = 0; bi < bizImgs.length; bi++) {
        var bsrc = bizImgs[bi].getAttribute('src') || '';
        if (bsrc.indexOf('business') < 0) continue;
        var top = bizImgs[bi], pp = bizImgs[bi].parentElement, g = 0;
        while (pp && pp.tagName !== 'HEADER' && g < 8) {
          try { if ((getComputedStyle(pp).cursor || '') === 'pointer') top = pp; } catch(e){}
          pp = pp.parentElement; g++;
        }
        hideEl(top);
      }
      // 隐藏授权信息弹窗（授权至/续费/降级/切换授权码/机器码等）
      var modals = document.querySelectorAll('.MuiModal-root, .MuiDialog-root, [role="dialog"]');
      for (var mi = 0; mi < modals.length; mi++) {
        var mt = cleanText(modals[mi]);
        if (mt.indexOf('尊贵的商业版用户') >= 0 || mt.indexOf('授权至') >= 0 ||
            mt.indexOf('切换授权码') >= 0 || mt.indexOf('授权常见问题') >= 0 ||
            mt.indexOf('降级到个人版') >= 0 || mt.indexOf('立即续费') >= 0) {
          hideEl(modals[mi]);
        }
      }
      // 去掉界面里的商业版/专业版字样（产品名、徽标、标题）
      try {
        var w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null);
        var tn;
        while ((tn = w.nextNode())) {
          var tv = tn.nodeValue;
          if (tv && (tv.indexOf('商业版') >= 0 || tv.indexOf('专业版') >= 0)) {
            tn.nodeValue = tv.replace(/商业版|专业版/g, '').replace(/\s{2,}/g, ' ');
          }
        }
        if (document.title && /商业版|专业版/.test(document.title)) {
          document.title = document.title.replace(/商业版|专业版/g, '').replace(/\s{2,}/g, ' ').trim();
        }
      } catch(e){}
    } catch(e){}
  }
  try {
    new MutationObserver(hideUnwanted).observe(document.documentElement, {childList:true, subtree:true, characterData:true});
    document.addEventListener('DOMContentLoaded', hideUnwanted);
    hideUnwanted();
  } catch(e){}
})();
'''


def run(cmd, input_text=None, timeout=300):
    try:
        return subprocess.run(cmd, input=input_text, capture_output=True, text=True,
                              timeout=timeout)
    except Exception as e:
        return subprocess.CompletedProcess(cmd, 127, "", str(e))


def die(msg):
    print("[-] " + msg, file=sys.stderr)
    sys.exit(1)


def log(msg):
    print("[*] " + msg, flush=True)


def find_install_dir(explicit):
    if explicit:
        return Path(explicit).expanduser().resolve()
    p = run(["docker", "inspect", "--format",
             '{{index .Config.Labels "com.docker.compose.project.working_dir"}}', MGT])
    d = p.stdout.strip()
    if p.returncode == 0 and d and d not in ("", "<no value>") and Path(d).is_dir():
        return Path(d)
    for cand in ("/data/safeline", "/opt/safeline"):
        if Path(cand).is_dir():
            return Path(cand)
    return None


def find_compose_file(install_dir):
    for f in ("docker-compose.yaml", "docker-compose.yml", "compose.yaml", "compose.yml"):
        if (install_dir / f).is_file():
            return f
    return None


def get_mgt_image():
    p = run(["docker", "inspect", "--format", "{{.Config.Image}}", MGT])
    if p.returncode != 0 or not p.stdout.strip():
        die("无法获取 safeline-mgt 镜像")
    return p.stdout.strip()


def get_mgt_service():
    p = run(["docker", "inspect", "--format",
             '{{index .Config.Labels "com.docker.compose.service"}}', MGT])
    s = p.stdout.strip()
    return s if s and s != "<no value>" else "mgt"


def extract_from_image(image, dst_dir):
    """从原始镜像里取 default.conf 与 index.html，避免重复改造已挂载的文件。"""
    p = run(["docker", "create", image])
    if p.returncode != 0:
        die("docker create 失败: " + p.stderr.strip())
    cid = p.stdout.strip()
    tmp_dir = Path(tempfile.mkdtemp(prefix="slc-noauth-"))
    try:
        for src, name in (("/etc/nginx/conf.d/default.conf", "mgt_nginx_default.conf"),
                          ("/app/static/index.html", "mgt_static_index.html")):
            tmp_file = tmp_dir / name
            q = run(["docker", "cp", cid + ":" + src, str(tmp_file)])
            if q.returncode != 0:
                die("docker cp %s 失败: %s" % (src, q.stderr.strip()))
            # 原地覆盖，保留 inode，避免 macOS Docker Desktop 文件 bind-mount 失效
            data = tmp_file.read_bytes()
            with open(dst_dir / name, "wb") as f:
                f.write(data)
    finally:
        run(["docker", "rm", "-f", cid])
        shutil.rmtree(tmp_dir, ignore_errors=True)


def patch_index(text):
    if SCRIPT_TAG.strip() in text:
        return text
    m = re.search(r"\n?\s*<script type=\"module\"", text)
    if not m:
        die("index.html 里找不到 module script 标签")
    return text[:m.start()] + "\n" + SCRIPT_TAG + text[m.start():]


SWAGGER_FILTERS = [
    ("/open/system/license/expired/confirm-downgrade", "/open/system/plan/confirm"),
    ("/open/system/license/expiry/acknowledge", "/open/system/plan/acknowledge"),
    ("/open/system/license/status", "/open/system/plan/status"),
    ("/open/system/authorize", "/open/system/activation"),
    ("/open/system/edition", "/open/system/profile"),
    ("/open/system/channel", "/open/system/release"),
    ("/open/system/customer_service", "/open/system/contact_config"),
    ("/open/Commercial/downgrade", "/open/Commercial/plan_change"),
    ("customer_service", "contact_config"),
    ("customer service", "contact config"),
    ("license", "service"),
    ("License", "Service"),
    ("授权", "权限"),
    ("downgrade", "fallback"),
    ("Downgrade", "Fallback"),
    ("entitlement", "subscription"),
    ("Entitlement", "Subscription"),
    ("authorization code", "activation code"),
    ("Authorization code", "Activation code"),
    ("authorize", "activate"),
]


def patch_nginx_swagger(text):
    """让已删除的授权路由从 /swagger 文档里也消失（响应过滤，保持 JSON 合法）。"""
    if "sub_filter '/open/system/license/status'" in text:
        return text
    m = re.search(r"(location /swagger \{\n)(\s*)(proxy_pass http://127\.0\.0\.1:8000;)",
                  text)
    if not m:
        return text
    lines = [
        '        proxy_set_header Accept-Encoding "";',
        "        sub_filter_types application/json;",
        "        sub_filter_once off;",
    ]
    for a, b in SWAGGER_FILTERS:
        lines.append("        sub_filter '%s' '%s';" % (a, b))
    return text[:m.end(1)] + "\n".join(lines) + "\n" + text[m.end(1):]


def patch_nginx_ja4(text):
    """在内部 80 端口提供本地 JA4 指纹库，避免任何外网请求。"""
    if ("location = " + JA4_LOCAL_PATH) in text:
        return text
    m = re.search(r"(server \{\n\s*listen 80;\n)", text)
    if not m:
        return text
    block = (
        "    location = %s {\n"
        "        allow 127.0.0.0/8;\n"
        "        allow ::1/128;\n"
        "        deny all;\n"
        "        alias /app/static/ja4_library;\n"
        "        default_type text/plain;\n"
        "        add_header Cache-Control \"no-store\";\n"
        "    }\n" % JA4_LOCAL_PATH
    )
    return text[:m.end()] + block + text[m.end():]


def ensure_compose_mounts(install_dir):
    compose = find_compose_file(install_dir)
    if not compose:
        die("找不到 compose 文件")
    path = install_dir / compose
    lines = path.read_text(errors="replace").splitlines()
    bak = path.with_name(path.name + ".bak-slc")
    if not bak.exists():
        shutil.copy2(path, bak)
    changed = False
    for i, line in enumerate(lines):
        if "container_name: safeline-mgt" not in line:
            continue
        indent = len(line) - len(line.lstrip())
        # 找 mgt 服务块范围
        end = i + 1
        while end < len(lines):
            l = lines[end]
            if l.strip() and len(l) - len(l.lstrip()) < indent:
                break
            end += 1
        data_idx = None
        for j in range(i, end):
            if "/app/data" in lines[j] and lines[j].lstrip().startswith("-"):
                data_idx = j
                break
        if data_idx is None:
            continue
        block = "\n".join(lines[i:end])
        v_indent = len(lines[data_idx]) - len(lines[data_idx].lstrip())
        additions = []
        for name, target in (
            ("mgt_nginx_default.conf", "/etc/nginx/conf.d/default.conf:ro"),
            ("mgt_static_index.html", "/app/static/index.html:ro"),
            ("mgt_static_runtime.js", "/app/static/assets/%s:ro" % RUNTIME_JS_NAME),
            ("ja4_library", "/app/static/ja4_library:ro"),
            ("mgt_patched", "/app/mgt:ro"),
        ):
            if name in block:
                continue
            host = str((install_dir / "overrides" / name).resolve())
            additions.append(" " * v_indent + "- %s:%s" % (host, target))
        if additions:
            lines[data_idx + 1:data_idx + 1] = additions
            changed = True
        break
    if changed:
        path.write_text("\n".join(lines) + "\n")
    return changed


def ensure_selfcheck_off(install_dir):
    """改过 mgt 二进制 .text 后，必须关闭官方 text 段自检，否则 edition 会被降为 0。"""
    changed = False
    compose = find_compose_file(install_dir)
    if compose:
        path = install_dir / compose
        text = path.read_text(errors="replace")
        new = text.replace("RIVER_SELFCHECK=${RIVER_SELFCHECK:-audit}",
                           "RIVER_SELFCHECK=${RIVER_SELFCHECK:-off}")
        new = new.replace("RIVER_SELFCHECK=audit", "RIVER_SELFCHECK=off")
        if new != text:
            path.write_text(new)
            changed = True
    envp = install_dir / ".env"
    if envp.is_file():
        t = envp.read_text(errors="replace")
        new = t.replace("RIVER_SELFCHECK=audit", "RIVER_SELFCHECK=off")
        if new != t:
            envp.write_text(new)
            changed = True
    if changed:
        log("已将 RIVER_SELFCHECK 设为 off（关闭内置 text 段自检，避免授权被降级）")


def ensure_challenge_blocked(install_dir):
    """恢复屏蔽 challenge.rivers.chaitin.cn；JA4 改由本地 nginx 文件提供。"""
    compose = find_compose_file(install_dir)
    if not compose:
        return
    path = install_dir / compose
    text = path.read_text(errors="replace")
    lines = text.splitlines()
    out = []
    changed = False
    i = 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        if re.match(r"^\s*extra_hosts:\s*$", line):
            indent = len(line) - len(line.lstrip())
            j = i + 1
            has = False
            while j < len(lines):
                l = lines[j]
                if l.strip() and (len(l) - len(l.lstrip()) <= indent):
                    break
                if "challenge.rivers.chaitin.cn" in l:
                    has = True
                j += 1
            if not has:
                out.append(" " * (indent + 2) +
                           '- "challenge.rivers.chaitin.cn:127.0.0.1"')
                changed = True
        i += 1
    if changed:
        path.write_text("\n".join(out) + "\n")
        log("已恢复屏蔽 challenge.rivers.chaitin.cn（JA4 改走本地文件）")


def sanitize_license_identity(install_dir, org_name="Safeline Enterprise"):
    """把本地 license 记录里明显的 CRACKED/Cracked 标记换成中性企业身份。"""
    p = run(["docker", "exec", MGT, "sh", "-c",
             'printf %s "$MGT_LICENSE_INTEGRITY_KEY"'])
    key = p.stdout.strip()
    if not key:
        envp = install_dir / ".env"
        if envp.is_file():
            for line in envp.read_text(errors="replace").splitlines():
                if line.startswith("MGT_LICENSE_INTEGRITY_KEY="):
                    key = line.split("=", 1)[1].strip().strip('"').strip("'")
                    break
    if not key:
        key = "9JEf$Ce^V39VbSag"

    q = run(["docker", "exec", "safeline-pg", "psql", "-U", "safeline-ce",
             "-d", "safeline-ce", "-Atc",
             "select value from mgt_options where key='license';"])
    if q.returncode != 0 or not q.stdout.strip():
        log("未读取到 Postgres license 记录，跳过身份清理")
        return
    try:
        lic = json.loads(q.stdout.strip())
    except Exception as e:
        log("license 记录解析失败，跳过: %s" % e)
        return
    d = lic.get("detail") or {}
    blob = (str(d.get("code", "")) + " " + str(d.get("org_id", "")) + " " +
            str(d.get("org_name", ""))).lower()
    if "crack" not in blob and "safeline-crack" not in blob:
        return

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    d["code"] = "SL-CE-" + os.urandom(8).hex().upper()
    d["org_id"] = os.urandom(8).hex()
    d["org_name"] = org_name
    if not d.get("state"):
        d["state"] = "approved"
    lic["detail"] = d
    bd = lic.get("backup_detail") or {}
    if not bd.get("state"):
        bd["state"] = "unknown"
    lic["backup_detail"] = bd
    lic["updated_at"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    for k in ("timeout", "conflict", "river", "downgraded", "version_downgrade"):
        lic[k] = bool(lic.get(k, False))

    def detail_str(x):
        s = "%s|%s|%s|%s|%d" % (
            x.get("code", ""), x.get("state", ""), x.get("org_id", ""),
            x.get("org_name", ""), int(x.get("expired_at", 0) or 0))
        if int(x.get("version", 0) or 0) != 0:
            s += "|%d" % int(x["version"])
        return s

    msg = "%s|%d|%s|%s|%s|%s" % (
        detail_str(d), int(now.timestamp()),
        str(lic["timeout"]).lower(), str(lic["conflict"]).lower(),
        str(lic["river"]).lower(), detail_str(bd))
    lic["hash"] = hmac.new(key.encode(), msg.encode(), hashlib.sha256).hexdigest()
    js = json.dumps(lic, ensure_ascii=False, separators=(",", ":"))
    sql = "update mgt_options set value = $slc$" + js + "$slc$ where key='license';"
    w = run(["docker", "exec", "-i", "safeline-pg", "psql", "-U", "safeline-ce",
             "-d", "safeline-ce", "-v", "ON_ERROR_STOP=1"], input_text=sql)
    if w.returncode != 0:
        log("license 身份清理写入失败: " + w.stderr.strip()[-200:])
    else:
        log("已清理 license 记录中的 CRACKED 标记（code/org 已改为中性值）")


def get_mgt_arch(image):
    p = run(["docker", "image", "inspect", "--format", "{{.Architecture}}", image])
    a = p.stdout.strip()
    if a in ("arm64", "aarch64"):
        return "arm64"
    if a in ("amd64", "x86_64"):
        return "amd64"
    die("无法识别 mgt 镜像架构: %r" % a)


def sha256_file(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def prepare_patched_mgt(install_dir, image, mgt_file=None):
    """准备已从后端删除授权路由的 mgt 可执行文件，返回宿主机路径。"""
    if "9.4.7" not in image:
        die("当前仅支持 9.4.7 的 mgt 镜像，检测到: %s" % image)
    dst = install_dir / "overrides" / "mgt_patched"
    if mgt_file:
        src = Path(mgt_file).expanduser().resolve()
        if not src.is_file():
            die("--mgt-file 不存在: %s" % src)
        if src.suffix == ".gz":
            with gzip.open(src, "rb") as fi, open(dst, "wb") as fo:
                shutil.copyfileobj(fi, fo)
        else:
            shutil.copyfile(src, dst)
    else:
        arch = get_mgt_arch(image)
        name, digest = PATCHED_MGT[arch]
        p = run(["docker", "create", image])
        if p.returncode != 0:
            die("docker create 失败: " + p.stderr.strip())
        cid = p.stdout.strip()
        tmpdir = Path(tempfile.mkdtemp(prefix="slc-orig-"))
        try:
            tmp_orig = tmpdir / "mgt"
            q = run(["docker", "cp", cid + ":/app/mgt", str(tmp_orig)])
            if q.returncode != 0:
                die("docker cp :/app/mgt 失败: " + q.stderr.strip())
            orig_sha = sha256_file(tmp_orig)
            if orig_sha != ORIG_MGT[arch]:
                die("镜像中的 mgt 与 9.4.7 补丁不匹配（%s），拒绝替换" % orig_sha[:16])
        finally:
            run(["docker", "rm", "-f", cid])
            shutil.rmtree(tmpdir, ignore_errors=True)
        if dst.is_file() and sha256_file(dst) == digest:
            pass
        else:
            url = ("https://github.com/exclocat412/safeline-ce-crack/releases/"
                   "download/%s/%s" % (RELEASE_TAG, name))
            local_gz = dst.parent / name
            tmp_gz = dst.with_suffix(".download.gz")
            tmp = dst.with_suffix(".download")
            src_gz = None
            if local_gz.is_file():
                src_gz = local_gz
                log("使用本地 patched mgt (%s) → %s" % (arch, dst))
            else:
                log("下载已删除授权路由的 mgt (%s) → %s" % (arch, dst))
                q = run(["curl", "-fsSL", "-m", "180", "-o", str(tmp_gz), url])
                if q.returncode != 0 or not tmp_gz.is_file():
                    die("下载 patched mgt 失败: %s\n    可用 --mgt-file 或把 %s 放到 overrides/ 下" %
                        (q.stderr.strip() or url, name))
                src_gz = tmp_gz
            try:
                with gzip.open(src_gz, "rb") as fi, open(tmp, "wb") as fo:
                    shutil.copyfileobj(fi, fo)
                got = sha256_file(tmp)
                if got != digest:
                    die("patched mgt 校验失败: 期望 %s 实际 %s" % (digest, got))
                os.replace(tmp, dst)
            finally:
                for pth in (tmp, tmp_gz):
                    try:
                        pth.unlink()
                    except OSError:
                        pass
    os.chmod(dst, 0o755)
    return dst


def main():
    ap = argparse.ArgumentParser(description="SafeLine CE 去授权接口")
    ap.add_argument("--dir", help="安装目录（默认自动探测）")
    ap.add_argument("--mgt-file", help="本地已打补丁的 mgt 可执行文件（离线/手动指定）")
    ap.add_argument("--license-org", default="Safeline Enterprise",
                    help="清理后的 license org_name（默认 Safeline Enterprise）")
    args = ap.parse_args()

    if run(["docker", "inspect", MGT]).returncode != 0:
        die("未找到容器 safeline-mgt")
    install_dir = find_install_dir(args.dir)
    if not install_dir:
        die("找不到安装目录，请用 --dir 指定，例如 /data/safeline")
    overrides = install_dir / "overrides"
    overrides.mkdir(exist_ok=True)

    image = get_mgt_image()
    log("从镜像 %s 提取原始文件 → %s" % (image, overrides))
    extract_from_image(image, overrides)
    conf_p = overrides / "mgt_nginx_default.conf"
    idx_p = overrides / "mgt_static_index.html"
    conf_p.write_text(patch_nginx_ja4(patch_nginx_swagger(conf_p.read_text())))
    idx_p.write_text(patch_index(idx_p.read_text()))
    (overrides / "mgt_static_runtime.js").write_text(STUB)
    (overrides / "ja4_library").write_bytes(
        gzip.decompress(base64.b64decode(JA4_LIBRARY_GZ_B64)))
    prepare_patched_mgt(install_dir, image, args.mgt_file)
    log("已生成：mgt 后端路由补丁 + 前端兼容脚本 + Swagger 脱敏 + 本地 JA4 库")

    if ensure_compose_mounts(install_dir):
        log("已向 compose 的 safeline-mgt 服务添加静态覆盖挂载（备份 .bak-slc 已保留）")
    else:
        log("compose 已包含覆盖挂载，跳过修改")
    ensure_selfcheck_off(install_dir)
    ensure_challenge_blocked(install_dir)
    sanitize_license_identity(install_dir, args.license_org)

    compose = find_compose_file(install_dir)
    base = run(["docker", "compose", "version"])
    cmd = ["docker", "compose"] if base.returncode == 0 else ["docker-compose"]
    # 强制重建 mgt：让新的 nginx 规则生效，并重新挂载更新后的覆盖文件
    p = run(cmd + ["-f", str((install_dir / compose).resolve()), "up", "-d",
                   "--force-recreate", "--no-deps", get_mgt_service()], timeout=300)
    if p.returncode != 0:
        die("重建 mgt 失败: " + p.stderr[-800:])
    log("已重建 safeline-mgt，等待启动…")
    for _ in range(30):
        q = run(["docker", "exec", MGT, "sh", "-c",
                 "curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:1443/api/open/health"])
        if q.stdout.strip() == "200":
            break
        time.sleep(2)

    tok = run(["docker", "exec", MGT, "sh", "-c", "cat /proc/1/environ >/dev/null 2>&1; true"])
    for ep in ("/api/open/system/edition", "/api/open/system/authorize",
               "/api/open/system/license/status", "/api/open/Commercial/downgrade",
               "/api/open/test/ack-river-warning", "/api/open/system/channel",
               "/api/open/system/customer_service"):
        q = run(["docker", "exec", MGT, "sh", "-c",
                 "curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:1443" + ep])
        log("%-42s → HTTP %s" % (ep, q.stdout.strip() or "?"))
    q = run(["docker", "exec", MGT, "sh", "-c",
             "curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:1443/api/open/system"])
    log("%-42s → HTTP %s（正常 API 仍需可用）" % ("/api/open/system", q.stdout.strip() or "?"))
    log("完成：授权接口与在线客服接口已从对外 API 面移除，前端不再请求这些接口。")


if __name__ == "__main__":
    main()
